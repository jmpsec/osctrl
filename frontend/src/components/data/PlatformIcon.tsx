import { Monitor } from 'lucide-react';
import type { IconType } from 'react-icons';
import { FaAmazon, FaApple, FaFreebsd, FaLinux, FaWindows } from 'react-icons/fa';
import {
  SiAlmalinux,
  SiAlpinelinux,
  SiArchlinux,
  SiCentos,
  SiDebian,
  SiFedora,
  SiKalilinux,
  SiOpensuse,
  SiRedhat,
  SiRockylinux,
  SiSuse,
  SiUbuntu,
} from 'react-icons/si';
import { cn } from '$/lib/cn';

export const PLATFORM_OPTIONS = [
  { id: 'linux', label: 'Linux' },
  { id: 'darwin', label: 'macOS' },
  { id: 'windows', label: 'Windows' },
  { id: 'freebsd', label: 'FreeBSD' },
  { id: 'all', label: 'All' },
] as const;

export type PlatformId = (typeof PLATFORM_OPTIONS)[number]['id'];

const PLATFORM_BRAND_ICONS: Record<Exclude<PlatformId, 'all'>, IconType> = {
  linux: FaLinux,
  darwin: FaApple,
  windows: FaWindows,
  freebsd: FaFreebsd,
};

const PLATFORM_COLORS: Record<PlatformId, string> = {
  linux: 'var(--plat-linux, var(--warning))',
  darwin: 'var(--plat-mac, var(--text-2))',
  windows: 'var(--plat-windows, var(--info))',
  freebsd: 'var(--danger)',
  all: 'var(--signal)',
};

export function PlatformIcon({
  platform,
  className,
}: {
  platform: PlatformId;
  className?: string;
}) {
  const iconClassName = cn('size-3.5 shrink-0', className);

  if (platform === 'all') {
    return (
      <Monitor
        aria-hidden
        className={iconClassName}
        color={PLATFORM_COLORS.all}
        strokeWidth={1.8}
      />
    );
  }

  const Icon = PLATFORM_BRAND_ICONS[platform];

  return (
    <Icon
      aria-hidden
      className={iconClassName}
      color={PLATFORM_COLORS[platform]}
    />
  );
}

const AMAZON = { Icon: FaAmazon, color: 'light-dark(#c77700, #ff9900)' };
// No logo available for Oracle Linux.
const ORACLE = { Icon: FaLinux, color: PLATFORM_COLORS.linux };

// Keyed by the platform osquery reports, which on Linux is the os-release ID.
// A Map, not an object: the value comes from the host, so "constructor" must miss.
// Colors are the brand's, shifted in one theme where it had under 3:1 contrast.
const DISTROS = new Map<string, { Icon: IconType; color: string }>([
  ['ubuntu', { Icon: SiUbuntu, color: '#e95420' }],
  ['debian', { Icon: SiDebian, color: 'light-dark(#a81d33, #b64154)' }],
  ['centos', { Icon: SiCentos, color: 'light-dark(#262577, #65649e)' }],
  ['rhel', { Icon: SiRedhat, color: '#ee0000' }],
  ['fedora', { Icon: SiFedora, color: 'light-dark(#4890c2, #51a2da)' }],
  ['arch', { Icon: SiArchlinux, color: '#1793d1' }],
  ['kali', { Icon: SiKalilinux, color: '#557c94' }],
  ['alpine', { Icon: SiAlpinelinux, color: 'light-dark(#0d597f, #2f7091)' }],
  ['rocky', { Icon: SiRockylinux, color: 'light-dark(#0e9d6e, #10b981)' }],
  ['almalinux', { Icon: SiAlmalinux, color: '#0069da' }],
  ['amzn', AMAZON],
  ['amazon', AMAZON],
  ['opensuse', { Icon: SiOpensuse, color: 'light-dark(#5f9a1f, #73ba25)' }],
  ['sles', { Icon: SiSuse, color: 'light-dark(#299e66, #30ba78)' }],
  ['oracle', ORACLE],
  ['ol', ORACLE],
]);

function platformFamily(value: string): Exclude<PlatformId, 'all'> | undefined {
  if (value.includes('darwin') || value.includes('mac') || value === 'osx') return 'darwin';
  if (value.startsWith('win')) return 'windows';
  if (value.includes('freebsd')) return 'freebsd';
  if (value.includes('linux')) return 'linux';
  return undefined;
}

/** Icon for the platform a host reports: its distro's logo and brand color when there is one. */
export function HostPlatformIcon({
  platform,
  color,
}: {
  platform: string;
  color?: string;
}) {
  const value = (platform || '').toLowerCase();
  // opensuse-leap and opensuse-tumbleweed share the opensuse logo.
  const distro = DISTROS.get(value.split('-')[0]);
  const family = platformFamily(value);
  const Icon = distro?.Icon ?? (family ? PLATFORM_BRAND_ICONS[family] : Monitor);

  return (
    <Icon
      aria-hidden
      className="size-3.5 shrink-0"
      color={color ?? distro?.color ?? (family ? PLATFORM_COLORS[family] : 'var(--text-3)')}
    />
  );
}
