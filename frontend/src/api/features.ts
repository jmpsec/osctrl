import { apiFetch } from './client';

export interface Features {
  events?: boolean;
  event_topics?: string[];
  posture: boolean;
  service_config: boolean;
  log_sinks?: boolean;
  auth_providers?: boolean;
  /** Alerting subsystem (--alerts-enabled). When false the alerts
   * routes are absent and the SPA hides the Alerts section. */
  alerts?: boolean;
  /** Health/system status (--health-enabled). When false the health routes
   * are absent and the SPA hides the Health section. */
  health?: boolean;
  /** Vulnerability monitoring (--vuln-enabled). When false the
   * /api/v1/vulnerabilities routes are absent and the SPA hides every
   * vulnerability surface. */
  vulnerabilities?: boolean;
  /** Santa sync server (--santa-enabled). When false the /api/v1/santa
   * routes are not registered (404; 503 only if the
   * manager is nil while enabled) and the SPA hides the Santa page. */
  santa?: boolean;
  /** Baseline drift detection (--baseline-enabled). When false the
   * /api/v1/baselines routes are absent and the SPA hides every baseline
   * surface. */
  baselines?: boolean;
  /** osctrl-tls runs with --enable-osctrld. Absent on older APIs, which
   * the SPA treats as disabled. Gates Extensions and Osquery versions. */
  osctrld?: boolean;
  accelerated: boolean;
  console?: boolean;
  file_explorer: boolean;
}

export function getFeatures(): Promise<Features> {
  return apiFetch<Features>('/api/v1/features');
}
