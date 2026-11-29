import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  createMemoryHistory,
  createRouter,
  createRoute,
  createRootRoute,
  RouterProvider,
  Outlet,
} from '@tanstack/react-router';
import axe from 'axe-core';
import { LoginPage } from './LoginPage';
import type { AuthMethod, LoginResult } from '$/api/client';

const mockListMethods = vi.fn<() => Promise<AuthMethod[]>>();
const mockLogin = vi.fn<() => Promise<LoginResult>>();
const mockSubmitMFACode = vi.fn();
const mockBeginEnrollment = vi.fn();
const mockFinishEnrollment = vi.fn();
const mockLoginWithSecurityKey = vi.fn();

vi.mock('$/api/client', () => ({
  login: () => mockLogin(),
  listAuthMethods: () => mockListMethods(),
}));

vi.mock('$/api/mfa', () => ({
  submitMFACode: (...args: unknown[]) => mockSubmitMFACode(...args),
  beginMFAEnrollment: (...args: unknown[]) => mockBeginEnrollment(...args),
  finishMFAEnrollment: (...args: unknown[]) => mockFinishEnrollment(...args),
  loginWithSecurityKey: (...args: unknown[]) => mockLoginWithSecurityKey(...args),
  isWebAuthnAvailable: () => true,
}));

function renderLogin() {
  const rootRoute = createRootRoute({ component: Outlet });
  const loginRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: '/login',
    component: LoginPage,
  });
  const appRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: '/_app',
    component: () => <div>App</div>,
  });
  const router = createRouter({
    routeTree: rootRoute.addChildren([loginRoute, appRoute]),
    history: createMemoryHistory({ initialEntries: ['/login'] }),
  });
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

describe('LoginPage accessibility', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('has no serious or critical axe violations', async () => {
    mockListMethods.mockResolvedValue([
      { type: 'password', loginUrl: '/api/v1/login' },
      { type: 'oidc', loginUrl: '/api/v1/auth/oidc/login' },
    ]);

    const { container } = renderLogin();
    await screen.findByRole('button', { name: /sign in/i });

    const results = await axe.run(container, {
      rules: {
        // The login page is a fragment in this test, not a full document.
        'color-contrast': { enabled: false },
        'document-title': { enabled: false },
        'html-has-lang': { enabled: false },
        'landmark-one-main': { enabled: false },
        'page-has-heading-one': { enabled: false },
      },
    });

    const serious = results.violations.filter(
      (violation) => violation.impact === 'serious' || violation.impact === 'critical',
    );
    expect(serious).toEqual([]);
  });
});
