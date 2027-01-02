import { describe, expect, it } from 'vitest';
import { render } from '@testing-library/react';
import { HostPlatformIcon, PlatformIcon } from './PlatformIcon';

const host = (platform: string) => render(<HostPlatformIcon platform={platform} />).container.innerHTML;
const linux = () => render(<PlatformIcon platform="linux" />).container.innerHTML;

describe('HostPlatformIcon', () => {
  it('gives each distro its own icon', () => {
    const distros = [
      'linux', 'ubuntu', 'debian', 'centos', 'rhel', 'fedora', 'arch', 'kali',
      'alpine', 'rocky', 'almalinux', 'amzn', 'opensuse', 'sles',
    ];
    expect(new Set(distros.map(host)).size).toBe(distros.length);
  });

  it.each([
    ['Ubuntu', 'ubuntu'],
    ['opensuse-leap', 'opensuse'],
    ['amazon', 'amzn'],
    ['macos', 'darwin'],
    ['win32', 'windows'],
  ])('treats %s as %s', (alias, canonical) => {
    expect(host(alias)).toBe(host(canonical));
  });

  it.each(['oracle', 'ol'])('falls back to the Linux icon for %s', (platform) => {
    expect(host(platform)).toBe(linux());
  });

  it('does not mistake darwin for windows', () => {
    expect(host('darwin')).not.toBe(host('windows'));
  });

  // The value is reported by the host, so it can be anything.
  it.each(['', 'solaris', 'constructor', '__proto__'])('shows the generic icon for %j', (platform) => {
    expect(host(platform)).toContain('lucide-monitor');
  });
});
