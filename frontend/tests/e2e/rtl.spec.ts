import { expect, test } from '@playwright/test';

// RTL layout smoke test: the app switches the document direction and keeps the
// login surface inside the viewport in Arabic. It is intentionally a layout
// assertion rather than a pixel snapshot so it does not need committed
// baselines.
test('login page mirrors in Arabic without horizontal overflow', async ({ context }) => {
  await context.route('**/api/v1/**', (route) =>
    route.fulfill({
      status: 401,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'unauthorized' }),
    }),
  );
  await context.route('**/api/v1/auth/methods', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify([{ type: 'password', loginUrl: '/api/v1/login' }]),
    }),
  );

  const page = await context.newPage();
  await page.addInitScript(() => {
    window.localStorage.setItem('osctrl.language', 'ar');
  });
  await page.goto('/login');

  await expect(page.locator('html')).toHaveAttribute('dir', 'rtl');
  await expect(page.locator('html')).toHaveAttribute('lang', 'ar');
  await expect(page.getByRole('button', { name: /تسجيل الدخول|Sign in/i })).toBeVisible();

  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflow, 'RTL login page should not scroll horizontally').toBeLessThanOrEqual(2);
});
