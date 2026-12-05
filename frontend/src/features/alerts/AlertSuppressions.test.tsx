import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fireEvent } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { SilenceEditorModal, AcknowledgementEditorModal } from './AlertSuppressions';
import type { AlertRule } from '$/api/alerts';

const mockCreateSilence = vi.fn();
const mockCreateAcknowledgement = vi.fn();

vi.mock('$/api/alerts', () => ({
  createAlertSilence: (...args: unknown[]) => mockCreateSilence(...args),
  createAlertAcknowledgement: (...args: unknown[]) => mockCreateAcknowledgement(...args),
}));

vi.mock('$/api/client', () => ({
  AuthError: class AuthError extends Error {
    readonly status = 401;
  },
  ApiError: class ApiError extends Error {},
}));

const envs = [
  { id: 5, name: 'prod' },
  { id: 6, name: 'dev' },
];

const envName = (id: number) => (id === 0 ? 'Global' : (envs.find((e) => e.id === id)?.name ?? `env ${id}`));

function makeRule(overrides: Partial<AlertRule> = {}): AlertRule {
  return {
    id: 1,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    name: 'sudoers-write',
    environment_id: 5,
    source: 'result_log',
    node_uuid: '',
    match_type: 'substring',
    match_field: 'path',
    match_value: '/etc/sudoers',
    status_severity: 'any',
    cooldown_minutes: 30,
    channel_ids: [1],
    enabled: true,
    info: '',
    ...overrides,
  };
}

const rules = [
  makeRule({ id: 1, name: 'sudoers-write', environment_id: 5 }),
  makeRule({ id: 2, name: 'node-inactive', environment_id: 0 }),
];

function renderModal(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { mutations: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

type SilenceBody = {
  environment_id: number;
  rule_id: number;
  node_uuid?: string;
  entity?: string;
  reason: string;
  starts_at?: string;
  ends_at: string;
};

/** Offset, in hours, between the submitted expiry and now. */
function hoursFromNow(iso: string): number {
  return (new Date(iso).getTime() - Date.now()) / 3_600_000;
}

beforeEach(() => {
  vi.clearAllMocks();
  mockCreateSilence.mockResolvedValue({});
  mockCreateAcknowledgement.mockResolvedValue({});
});

describe('SilenceEditorModal', () => {
  it('creates a silence for every rule that starts now and ends after the preset', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn();
    renderModal(
      <SilenceEditorModal rules={rules} envs={envs} envName={envName} onClose={vi.fn()} onSaved={onSaved} />,
    );
    // Defaults: global environment, every rule, starts now, ends in one hour.
    expect(screen.getByLabelText('Environment')).toHaveValue('0');
    expect(screen.getByLabelText('Rule')).toHaveValue('0');
    expect(screen.getByLabelText('Starts')).toHaveValue('now');
    expect(screen.getByLabelText('Ends')).toHaveValue('1h');

    await user.selectOptions(screen.getByLabelText('Environment'), '5');
    await user.selectOptions(screen.getByLabelText('Rule'), '1');
    await user.type(screen.getByLabelText(/^Node UUID/), 'U-1');
    await user.type(screen.getByLabelText(/^Entity/), 'U-1:file_events');
    await user.type(screen.getByLabelText('Reason'), '  Patching window  ');
    await user.click(screen.getByRole('button', { name: 'Create silence' }));

    await waitFor(() => expect(mockCreateSilence).toHaveBeenCalledTimes(1));
    const body = mockCreateSilence.mock.calls[0][0] as SilenceBody;
    expect(body).toMatchObject({
      environment_id: 5,
      rule_id: 1,
      node_uuid: 'U-1',
      entity: 'U-1:file_events',
      reason: 'Patching window',
    });
    // No starts_at: the server defaults it to now.
    expect(body.starts_at).toBeUndefined();
    expect(hoursFromNow(body.ends_at)).toBeGreaterThan(0.95);
    expect(hoursFromNow(body.ends_at)).toBeLessThan(1.05);
    expect(onSaved).toHaveBeenCalled();
  });

  it('omits blank node and entity instead of sending empty strings', async () => {
    const user = userEvent.setup();
    renderModal(
      <SilenceEditorModal rules={rules} envs={envs} envName={envName} onClose={vi.fn()} onSaved={vi.fn()} />,
    );
    await user.type(screen.getByLabelText('Reason'), 'Maintenance');
    await user.selectOptions(screen.getByLabelText('Ends'), '7d');
    await user.click(screen.getByRole('button', { name: 'Create silence' }));

    await waitFor(() => expect(mockCreateSilence).toHaveBeenCalledTimes(1));
    const body = mockCreateSilence.mock.calls[0][0] as SilenceBody;
    expect(body.node_uuid).toBeUndefined();
    expect(body.entity).toBeUndefined();
    expect(hoursFromNow(body.ends_at)).toBeGreaterThan(24 * 7 - 0.1);
  });

  it('requires a reason', async () => {
    const user = userEvent.setup();
    renderModal(
      <SilenceEditorModal rules={rules} envs={envs} envName={envName} onClose={vi.fn()} onSaved={vi.fn()} />,
    );
    await user.click(screen.getByRole('button', { name: 'Create silence' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Reason is required');
    expect(mockCreateSilence).not.toHaveBeenCalled();
  });

  it('sends a scheduled window with both times as RFC3339 and refuses one that ends before it starts', async () => {
    const user = userEvent.setup();
    renderModal(
      <SilenceEditorModal rules={rules} envs={envs} envName={envName} onClose={vi.fn()} onSaved={vi.fn()} />,
    );
    await user.type(screen.getByLabelText('Reason'), 'Backup window');
    await user.selectOptions(screen.getByLabelText('Starts'), 'scheduled');
    const start = screen.getByLabelText('Starts at');
    await user.selectOptions(screen.getByLabelText('Ends'), 'custom');
    const end = screen.getByLabelText('Ends (Other)');

    // End before start: refused locally, nothing is sent.
    fireEvent.change(start, { target: { value: '2030-06-01T04:00' } });
    fireEvent.change(end, { target: { value: '2030-06-01T02:00' } });
    await user.click(screen.getByRole('button', { name: 'Create silence' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('End time must be after the start time');
    expect(mockCreateSilence).not.toHaveBeenCalled();

    // A valid window goes out as UTC RFC3339 timestamps.
    fireEvent.change(end, { target: { value: '2030-06-01T06:00' } });
    await user.click(screen.getByRole('button', { name: 'Create silence' }));
    await waitFor(() => expect(mockCreateSilence).toHaveBeenCalledTimes(1));
    const body = mockCreateSilence.mock.calls[0][0] as SilenceBody;
    expect(body.starts_at).toMatch(/^2030-06-01T0\d:00:00(\.\d{3})?Z$/);
    expect(body.ends_at).toMatch(/^2030-06-01T0\d:00:00(\.\d{3})?Z$/);
    expect(new Date(body.ends_at).getTime()).toBeGreaterThan(new Date(body.starts_at!).getTime());
  });

  it('refuses an end time in the past', async () => {
    const user = userEvent.setup();
    renderModal(
      <SilenceEditorModal rules={rules} envs={envs} envName={envName} onClose={vi.fn()} onSaved={vi.fn()} />,
    );
    await user.type(screen.getByLabelText('Reason'), 'Too late');
    await user.selectOptions(screen.getByLabelText('Ends'), 'custom');
    fireEvent.change(screen.getByLabelText('Ends (Other)'), { target: { value: '2000-01-01T00:00' } });
    await user.click(screen.getByRole('button', { name: 'Create silence' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('End time must be in the future');
    expect(mockCreateSilence).not.toHaveBeenCalled();
  });

  it('surfaces the API rejection', async () => {
    const user = userEvent.setup();
    mockCreateSilence.mockRejectedValue(new Error('invalid alert silence: reason is required'));
    renderModal(
      <SilenceEditorModal rules={rules} envs={envs} envName={envName} onClose={vi.fn()} onSaved={vi.fn()} />,
    );
    await user.type(screen.getByLabelText('Reason'), 'x');
    await user.click(screen.getByRole('button', { name: 'Create silence' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('invalid alert silence: reason is required');
  });
});

describe('AcknowledgementEditorModal', () => {
  it('scopes the environment to the chosen rule and defaults to a 24h expiry', async () => {
    const user = userEvent.setup();
    renderModal(
      <AcknowledgementEditorModal rules={rules} envs={envs} envName={envName} onClose={vi.fn()} onSaved={vi.fn()} />,
    );
    expect(screen.getByLabelText('Rule')).toHaveValue('0');
    await user.selectOptions(screen.getByLabelText('Rule'), '1');
    expect(screen.getByLabelText('Environment')).toHaveValue('5');
    expect(screen.getByLabelText('Expiration')).toHaveValue('24h');
    await user.type(screen.getByLabelText(/^Note/), 'On it');
    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));

    await waitFor(() => expect(mockCreateAcknowledgement).toHaveBeenCalledTimes(1));
    const body = mockCreateAcknowledgement.mock.calls[0][0] as Record<string, unknown>;
    expect(body).toMatchObject({ rule_id: 1, environment_id: 5, note: 'On it' });
    expect(body.node_uuid).toBeUndefined();
    expect(hoursFromNow(body.expires_at as string)).toBeGreaterThan(23.9);
  });

  it('defaults a global rule to every environment and lets the operator override it', async () => {
    const user = userEvent.setup();
    renderModal(
      <AcknowledgementEditorModal rules={rules} envs={envs} envName={envName} onClose={vi.fn()} onSaved={vi.fn()} />,
    );
    await user.selectOptions(screen.getByLabelText('Rule'), '2');
    expect(screen.getByLabelText('Environment')).toHaveValue('0');
    await user.selectOptions(screen.getByLabelText('Environment'), '6');
    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    await waitFor(() => expect(mockCreateAcknowledgement).toHaveBeenCalledTimes(1));
    // React Query passes (variables, context); the body is the first argument.
    expect(mockCreateAcknowledgement.mock.calls[0][0]).toMatchObject({ rule_id: 2, environment_id: 6 });
  });

  it('keeps a preset from a history row and sends a custom expiry as ISO', async () => {
    const user = userEvent.setup();
    renderModal(
      <AcknowledgementEditorModal
        rules={rules}
        envs={envs}
        envName={envName}
        preset={{ rule_id: 1, environment_id: 5, node_uuid: 'U-1', entity: 'U-1:file_events' }}
        onClose={vi.fn()}
        onSaved={vi.fn()}
      />,
    );
    expect(screen.getByLabelText('Rule')).toHaveValue('1');
    expect(screen.getByLabelText(/^Node UUID/)).toHaveValue('U-1');
    expect(screen.getByLabelText(/^Entity/)).toHaveValue('U-1:file_events');

    await user.selectOptions(screen.getByLabelText('Expiration'), 'custom');
    fireEvent.change(screen.getByLabelText('Expiration (Other)'), { target: { value: '2031-03-04T12:30' } });
    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    await waitFor(() => expect(mockCreateAcknowledgement).toHaveBeenCalledTimes(1));
    expect(mockCreateAcknowledgement.mock.calls[0][0]).toMatchObject({
      rule_id: 1,
      environment_id: 5,
      node_uuid: 'U-1',
      entity: 'U-1:file_events',
      expires_at: new Date('2031-03-04T12:30').toISOString(),
    });
  });

  it('requires a rule and refuses a past expiry', async () => {
    const user = userEvent.setup();
    renderModal(
      <AcknowledgementEditorModal rules={rules} envs={envs} envName={envName} onClose={vi.fn()} onSaved={vi.fn()} />,
    );
    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Select the rule to acknowledge');
    expect(mockCreateAcknowledgement).not.toHaveBeenCalled();

    await user.selectOptions(screen.getByLabelText('Rule'), '1');
    await user.selectOptions(screen.getByLabelText('Expiration'), 'custom');
    fireEvent.change(screen.getByLabelText('Expiration (Other)'), { target: { value: '1999-01-01T00:00' } });
    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Expiry must be in the future');
    expect(mockCreateAcknowledgement).not.toHaveBeenCalled();
  });

  it('explains that there is nothing to acknowledge when no rule exists', async () => {
    const user = userEvent.setup();
    renderModal(
      <AcknowledgementEditorModal rules={[]} envs={envs} envName={envName} onClose={vi.fn()} onSaved={vi.fn()} />,
    );
    const dialog = within(screen.getByRole('dialog'));
    expect(dialog.getByText(/No alert rules yet/)).toBeInTheDocument();
    expect(dialog.getByRole('option', { name: 'Select a rule…' })).toBeInTheDocument();
    expect(dialog.queryByRole('option', { name: 'sudoers-write' })).not.toBeInTheDocument();
    await user.click(dialog.getByRole('button', { name: 'Acknowledge' }));
    expect(await dialog.findByRole('alert')).toHaveTextContent('Select the rule to acknowledge');
  });
});
