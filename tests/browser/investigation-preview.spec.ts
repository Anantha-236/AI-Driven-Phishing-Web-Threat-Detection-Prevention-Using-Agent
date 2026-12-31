import { test, expect } from './fixtures';
import { readFile } from 'node:fs/promises';

test('live investigation follows selected tabs and reflects page changes without exposing URL paths', async ({ context }) => {
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  const firstPage = await context.newPage();
  await firstPage.goto('http://127.0.0.1:41731/benign?private_query=DO_NOT_EXPORT');
  await expect(firstPage.locator('html')).toHaveAttribute('data-capstone-observer-observing', 'success');

  const secondPage = await context.newPage();
  await secondPage.goto('http://localhost:41731/benign');

  const tabIds = await worker.evaluate(async urls => {
    const tabs = await chrome.tabs.query({});
    return urls.map(url => tabs.find(tab => tab.url?.startsWith(url))?.id ?? null);
  }, ['http://127.0.0.1:41731/benign', 'http://localhost:41731/benign']);
  const [firstTabId, secondTabId] = tabIds;
  expect(firstTabId).not.toBeNull();
  expect(secondTabId).not.toBeNull();

  const reportPage = await context.newPage();
  const extensionId = worker.url().split('/')[2];
  await reportPage.goto(`chrome-extension://${extensionId}/src/ui/investigation-preview.html?returnTab=${firstTabId}`);
  await expect(reportPage.locator('#current-origin')).toHaveText('http://127.0.0.1:41731');
  await expect(reportPage.getByText('LIVE BROWSER DATA')).toBeVisible();
  await expect(reportPage.getByRole('tab', { name: 'Domains' })).toBeVisible();
  await expect(reportPage.locator('body')).not.toContainText('DO_NOT_EXPORT');
  await reportPage.getByRole('tab', { name: 'Domains' }).click();
  await expect(reportPage.locator('#public-lookups-enabled')).not.toBeChecked();
  await expect(reportPage.locator('#public-lookup-status')).toContainText('No hostname has been sent');
  await reportPage.locator('#public-lookups-enabled').check();
  await expect(reportPage.locator('#public-lookup-status')).toContainText('0 host(s) checked');
  await expect(reportPage.locator('#public-lookup-results')).toContainText('No eligible public hostnames');
  await reportPage.locator('#public-lookups-enabled').uncheck();
  await reportPage.getByRole('tab', { name: 'Overview' }).click();

  await reportPage.locator('#browser-tab').selectOption(String(secondTabId));
  await expect(reportPage.locator('#current-origin')).toHaveText('http://localhost:41731');

  await worker.evaluate(async id => { await chrome.tabs.update(id, { active: true }); }, firstTabId!);
  await expect(reportPage.locator('#browser-tab')).toHaveValue(String(firstTabId));
  await expect(reportPage.locator('#current-origin')).toHaveText('http://127.0.0.1:41731');

  await reportPage.getByRole('tab', { name: 'Evidence' }).click();
  const evidence = reportPage.locator('#evidence-grid');
  await expect(evidence).toContainText(/\d+ scanned;/);
  const before = await evidence.innerText();
  const beforeCount = Number(before.match(/(\d+) scanned;/)?.[1] ?? 0);

  await firstPage.evaluate(() => {
    const link = document.createElement('a');
    link.href = '/dynamic-added-link';
    link.textContent = 'New page link';
    document.body.append(link);
  });
  await expect.poll(async () => Number((await evidence.innerText()).match(/(\d+) scanned;/)?.[1] ?? 0)).toBeGreaterThan(beforeCount);

  const downloadPromise = reportPage.waitForEvent('download');
  await reportPage.getByRole('button', { name: 'Export redacted JSON' }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe('threat-detector-investigation-redacted.json');
  const downloadPath = await download.path();
  expect(downloadPath).not.toBeNull();
  const exported = await readFile(downloadPath!, 'utf8');
  expect(exported).not.toContain('DO_NOT_EXPORT');
  expect(exported).not.toContain('/benign');
});
