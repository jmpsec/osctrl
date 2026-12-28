import { useState } from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { PacksForm, ScheduleForm } from './QueryForms';

const saved = vi.fn();
const last = () => JSON.parse(saved.mock.lastCall![0] as string) as Record<string, unknown>;

function show(Form: typeof ScheduleForm, initial: unknown, tags: string[] | undefined = ['db', 'web']) {
  function Host() {
    const [value, setValue] = useState(typeof initial === 'string' ? initial : JSON.stringify(initial));
    return <Form tags={tags} value={value} onChange={(next) => { saved(next); setValue(next); }} />;
  }
  render(<Host />);
  return userEvent.setup();
}

describe('ScheduleForm', () => {
  beforeEach(() => vi.clearAllMocks());

  it('adds a query', async () => {
    const user = show(ScheduleForm, {});
    expect(screen.getByText('No scheduled queries.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Add query' }));
    await user.type(screen.getByLabelText('Name'), ' users ');
    await user.type(screen.getByLabelText('SQL'), 'SELECT * FROM users;');
    await user.selectOptions(screen.getByLabelText('Results'), 'All rows on every run (snapshot)');
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({ users: { query: 'SELECT * FROM users;', interval: 3600, snapshot: true } });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByRole('row', { name: /users.*1 h.*Snapshot/ })).toBeInTheDocument();
  });

  it('changes only the edited fields, and keeps the place and unknown keys', async () => {
    const user = show(ScheduleForm, {
      a: { query: 'select 1', interval: '60', removed: false, platform: 'linux', shard: 20, profile_id: 'p' },
      b: { query: 'select 2', interval: 60 },
    });
    await user.click(screen.getByRole('button', { name: 'Edit a' }));
    expect(screen.getByLabelText('Log removed rows')).not.toBeChecked();
    await user.clear(screen.getByLabelText('Name'));
    await user.type(screen.getByLabelText('Name'), 'c');
    await user.clear(screen.getByLabelText('Platforms'));
    await user.click(screen.getByLabelText('Stop running it if it uses too many resources'));
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({
      c: { query: 'select 1', interval: '60', removed: false, shard: 20, profile_id: 'p', denylist: false },
      b: { query: 'select 2', interval: 60 },
    });
    expect(Object.keys(last())).toEqual(['c', 'b']);
  });

  it('sends a query only to hosts with a tag, and back to every host', async () => {
    const user = show(ScheduleForm, { a: { query: 'select 1', interval: 60 } });
    await user.click(screen.getByRole('button', { name: 'Edit a' }));
    const tags = screen.getByRole('group', { name: 'Only hosts tagged' });
    await user.click(within(tags).getByLabelText('web'));
    await user.click(within(tags).getByLabelText('db'));
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({ a: { query: 'select 1', interval: 60, osctrl_tags: ['web', 'db'] } });
    expect(screen.getByRole('row', { name: /select 1/ })).toHaveTextContent('Only hosts tagged web or db');

    await user.click(screen.getByRole('button', { name: 'Edit a' }));
    await user.click(screen.getByLabelText('web'));
    await user.click(screen.getByLabelText('db'));
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({ a: { query: 'select 1', interval: 60 } });
  });

  it('keeps a tag that no longer exists until it is unticked', async () => {
    const user = show(ScheduleForm, { a: { query: 'select 1', interval: 60, osctrl_tags: ['gone'] } });
    await user.click(screen.getByRole('button', { name: 'Edit a' }));
    expect(screen.getByLabelText('gone (no such tag)')).toBeChecked();
    await user.clear(screen.getByLabelText('SQL'));
    await user.type(screen.getByLabelText('SQL'), 'select 2');
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({ a: { query: 'select 2', interval: 60, osctrl_tags: ['gone'] } });
  });

  it('says so when there are no tags', async () => {
    const user = show(ScheduleForm, {}, []);
    await user.click(screen.getByRole('button', { name: 'Add query' }));
    expect(screen.getByText('This environment has no tags.')).toBeInTheDocument();
  });

  it.each([
    ['a name', '', 'select 1', '60', 'Enter a name.'],
    ['a free name', 'taken', 'select 1', '60', '"taken" already exists.'],
    ['a usable name', '__proto__', 'select 1', '60', '"__proto__" cannot be used as a name.'],
    ['SQL', 'n', ' ', '60', 'Enter the SQL.'],
    ['an interval', 'n', 'select 1', '0', 'The interval must be a whole number from 1 to 604800 seconds (one week).'],
    ['an interval of a week at most', 'n', 'select 1', '604801', 'The interval must be a whole number from 1 to 604800 seconds (one week).'],
  ])('asks for %s', async (_what, name, sql, interval, message) => {
    const user = show(ScheduleForm, { taken: { query: 'select 1', interval: 60 } });
    await user.click(screen.getByRole('button', { name: 'Add query' }));
    if (name) await user.type(screen.getByLabelText('Name'), name);
    await user.type(screen.getByLabelText('SQL'), sql);
    await user.clear(screen.getByLabelText('Interval (seconds)'));
    await user.type(screen.getByLabelText('Interval (seconds)'), interval);
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(screen.getByRole('alert')).toHaveTextContent(message);
    expect(saved).not.toHaveBeenCalled();
  });

  it('removes a query', async () => {
    const user = show(ScheduleForm, { a: { query: 'select 1', interval: 60 }, b: { query: 'select 2', interval: 60 } });
    await user.click(screen.getByRole('button', { name: 'Remove a' }));
    expect(last()).toEqual({ b: { query: 'select 2', interval: 60 } });
  });

  it.each(['{', '[]', 'null'])('does not touch a section that is not an object: %s', (value) => {
    show(ScheduleForm, value);
    expect(screen.getByRole('alert')).toHaveTextContent('Fix it in the JSON view');
    expect(screen.queryByRole('button', { name: 'Add query' })).not.toBeInTheDocument();
  });
});

describe('PacksForm', () => {
  beforeEach(() => vi.clearAllMocks());

  it('adds a pack and a query to it', async () => {
    const user = show(PacksForm, {});
    await user.click(screen.getByRole('button', { name: 'Add pack' }));
    await user.type(screen.getByLabelText('Name'), 'it');
    await user.type(screen.getByLabelText('Platforms'), 'darwin');
    await user.type(screen.getByLabelText('Percentage of hosts'), '10');
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({ it: { queries: {}, platform: 'darwin', shard: 10 } });
    await user.click(within(screen.getByRole('group', { name: 'Pack it' })).getByRole('button', { name: 'Add query' }));
    await user.type(screen.getByLabelText('Name'), 'q');
    await user.type(screen.getByLabelText('SQL'), 'select 1');
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({ it: { queries: { q: { query: 'select 1', interval: 3600 } }, platform: 'darwin', shard: 10 } });
  });

  it('edits a pack without touching its queries or discovery', async () => {
    const pack = { queries: { q: { query: 'select 1', interval: 60 } }, discovery: ['select 1;'], version: '5.0.0', custom: 1 };
    const user = show(PacksForm, { p: pack, z: '/etc/z.conf' });
    expect(screen.getByText(/1 discovery query/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit pack p' }));
    await user.clear(screen.getByLabelText('Minimum osquery version'));
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({ p: { queries: pack.queries, discovery: pack.discovery, custom: 1 }, z: '/etc/z.conf' });
  });

  it('sends a whole pack only to hosts with a tag', async () => {
    const user = show(PacksForm, { ir: { queries: { a: { query: 'select 1', interval: 60 } } }, file: '/f.conf' });
    await user.click(screen.getByRole('button', { name: 'Edit a' }));
    expect(screen.queryByRole('group', { name: 'Only hosts tagged' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    await user.click(screen.getByRole('button', { name: 'Edit pack file' }));
    expect(screen.queryByRole('group', { name: 'Only hosts tagged' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    await user.click(screen.getByRole('button', { name: 'Edit pack ir' }));
    await user.click(screen.getByLabelText('web'));
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({ ir: { queries: { a: { query: 'select 1', interval: 60 } }, osctrl_tags: ['web'] }, file: '/f.conf' });
    expect(screen.getByRole('group', { name: 'Pack ir' })).toHaveTextContent('only hosts tagged web');
  });

  it('handles a pack that is a file on the hosts', async () => {
    const user = show(PacksForm, { z: '/etc/z.conf' });
    const group = screen.getByRole('group', { name: 'Pack z' });
    expect(group).toHaveTextContent('/etc/z.conf');
    expect(within(group).queryByRole('button', { name: 'Add query' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Edit pack z' }));
    await user.clear(screen.getByLabelText('Path on the hosts'));
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Enter the path.');
    await user.type(screen.getByLabelText('Path on the hosts'), '/etc/y.conf');
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({ z: '/etc/y.conf' });
  });

  const packFile = (content: string, name = 'incident-response.conf') => new File([content], name);

  it('imports a pack file, with the comments osquery allows', async () => {
    const user = show(PacksForm, { other: { queries: {} } });
    await user.click(screen.getByRole('button', { name: 'Import pack' }));
    await user.upload(screen.getByLabelText('Pack file'), packFile('# note\n{\n  // linux\n  "platform": "linux",\n"queries": {"cron": {"query": "SELECT * \\\nFROM crontab;", "interval": "60", "description": "kept"}}}'));
    expect(await screen.findByText('1 query found.')).toBeInTheDocument();
    expect(screen.getByLabelText('Name')).toHaveValue('incident-response');
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({
      other: { queries: {} },
      'incident-response': { platform: 'linux', queries: { cron: { query: 'SELECT * FROM crontab;', interval: '60', description: 'kept' } } },
    });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('names the pack after the file chosen last', async () => {
    const user = show(PacksForm, {});
    await user.click(screen.getByRole('button', { name: 'Import pack' }));
    await user.upload(screen.getByLabelText('Pack file'), packFile('{}', 'wrong.conf'));
    expect(await screen.findByRole('alert')).toHaveTextContent('it has no queries');
    await user.upload(screen.getByLabelText('Pack file'), packFile('{"queries":{"a":{"query":"select 1"}}}', 'right.conf'));
    await screen.findByText('1 query found.');
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Name')).toHaveValue('right');
  });

  it('replaces a pack only when asked to', async () => {
    const user = show(PacksForm, { ir: { queries: { old: { query: 'select 1' } } }, z: '/z.conf' });
    await user.click(screen.getByRole('button', { name: 'Import pack' }));
    expect(screen.queryByLabelText(/^Replace/)).not.toBeInTheDocument();
    await user.upload(screen.getByLabelText('Pack file'), packFile('{"queries":{"new":{"query":"select 2"}}}', 'ir.json'));
    await screen.findByText('1 query found.');
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(screen.getByRole('alert')).toHaveTextContent('"ir" already exists.');
    expect(saved).not.toHaveBeenCalled();
    await user.click(screen.getByLabelText('Replace the pack with this name'));
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(last()).toEqual({ ir: { queries: { new: { query: 'select 2' } } }, z: '/z.conf' });
    expect(Object.keys(last())).toEqual(['ir', 'z']);
  });

  it.each([
    ['broken JSON', '{"queries":', /not valid JSON/],
    ['no queries', '{"queries":{}}', /has no queries/],
    ['a full configuration', '{"schedule":{"a":{"query":"select 1"}}}', /has no queries/],
    ['a query without SQL', '{"queries":{"a":{"interval":60}}}', /"a" has no SQL/],
  ])('refuses a file with %s', async (_, content, message) => {
    const user = show(PacksForm, {});
    await user.click(screen.getByRole('button', { name: 'Import pack' }));
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Choose a pack file.');
    await user.upload(screen.getByLabelText('Pack file'), packFile(content));
    expect(await screen.findByText(message)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    expect(saved).not.toHaveBeenCalled();
  });

  it('exports a pack as a file osquery reads', async () => {
    const pack = { platform: 'linux', queries: { a: { query: 'select 1 < 2', custom: 1 } } };
    const user = show(PacksForm, { ir: pack, file: '/f.conf' });
    const create = vi.fn((_: Blob) => 'blob:x');
    Object.assign(URL, { createObjectURL: create, revokeObjectURL: vi.fn() });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      expect(this.download).toBe('ir.conf');
    });
    await user.click(screen.getByRole('button', { name: 'Export pack ir' }));
    expect(click).toHaveBeenCalledOnce();
    click.mockRestore();
    expect(JSON.parse(await create.mock.calls[0][0].text())).toEqual(pack);
    expect(screen.queryByRole('button', { name: 'Export pack file' })).not.toBeInTheDocument();
  });

  it('removes a query from a pack, and a pack', async () => {
    const user = show(PacksForm, { p: { queries: { q: { query: 'select 1', interval: 60 } } }, z: '/etc/z.conf' });
    await user.click(screen.getByRole('button', { name: 'Remove q' }));
    expect(last()).toEqual({ p: { queries: {} }, z: '/etc/z.conf' });
    await user.click(screen.getByRole('button', { name: 'Remove pack p' }));
    expect(last()).toEqual({ z: '/etc/z.conf' });
  });
});
