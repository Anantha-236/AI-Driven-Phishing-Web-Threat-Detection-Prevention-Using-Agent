import type { EventSecurityReport } from '../core/assessment';
import type { AgentRuntimeSnapshot } from '../background/typed-events';
import type { PublicDomainIntelligence } from '../core/public-domain-intelligence';
import { getRegistrableDomain } from '../core/public-domain-intelligence';

interface InvestigationTab {
  tab_id: number;
  origin: string | null;
  active?: boolean;
  status?: string;
  window_id?: number;
}

interface InvestigationEvent {
  event_seq: number;
  event_type: string;
  timestamp_ms: number;
  frame_id: number;
  request_type: string | null;
  frame_origin: string | null;
  target_origin: string | null;
  destination_origin: string | null;
  initiator_origin: string | null;
  sensitive_type: string | null;
  interaction_type: string | null;
}

interface LinkFinding {
  frame_id?: number;
  index?: number;
  kind?: string;
  target_host?: string | null;
  redirect_host?: string | null;
  redirect_relation?: string | null;
  reputation?: string;
  reasons?: string[];
}

interface LinkScan {
  scanned_count: number;
  hidden_count: number;
  same_host_count: number;
  cross_host_count: number;
  same_host_redirect_count: number;
  cross_host_redirect_count: number;
  finding_count: number;
  known_malicious_count: number;
  complete: boolean;
  findings: LinkFinding[];
  updated_at: number;
}

interface TabInvestigation {
  ok: boolean;
  error?: string;
  tab: InvestigationTab;
  report: EventSecurityReport | null;
  agent_runtime: AgentRuntimeSnapshot | null;
  link_scan: LinkScan | null;
  events: InvestigationEvent[];
  coverage?: {
    incomplete: boolean;
    dropped_events: number;
    events_returned: number;
  };
}

interface PublicLookupResponse {
  ok: boolean;
  error?: string;
  results?: PublicDomainIntelligence[];
  omitted_count?: number;
}

const $ = <T extends HTMLElement>(id: string): T => {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing investigation UI element: ${id}`);
  return element as T;
};

const tabPicker = $<HTMLSelectElement>('browser-tab');
const rescanButton = $<HTMLButtonElement>('rescan-tab');
const liveBadge = $<HTMLElement>('live-badge');
const updatedAt = $<HTMLElement>('updated-at');
const publicLookupsToggle = $<HTMLInputElement>('public-lookups-enabled');
let tabs: InvestigationTab[] = [];
let selectedTabId: number | null = null;
let refreshTimer: ReturnType<typeof setTimeout> | null = null;
let storageTimer: ReturnType<typeof setTimeout> | null = null;
let publicLookupsEnabled = false;
let observedHosts: string[] = [];
let publicLookupSignature = '';
let publicLookupRequestId = 0;
let publicLookupResults: PublicDomainIntelligence[] = [];

function safeOrigin(input: unknown): string | null {
  if (typeof input !== 'string') return null;
  try {
    const url = new URL(input);
    return ['http:', 'https:'].includes(url.protocol) ? url.origin : null;
  } catch {
    return null;
  }
}

function hostFor(input: unknown): string | null {
  const origin = safeOrigin(input);
  if (!origin) return null;
  try { return new URL(origin).hostname; } catch { return null; }
}

function setText(id: string, value: string): void {
  $(id).textContent = value;
}

function appendRow(container: HTMLElement, title: string, detail: string): void {
  const row = document.createElement('article');
  row.className = 'data-row';
  const heading = document.createElement('strong');
  heading.textContent = title;
  const description = document.createElement('div');
  description.textContent = detail;
  row.append(heading, description);
  container.append(row);
}

function renderEmpty(containerId: string, message: string): void {
  const container = $(containerId);
  container.replaceChildren();
  const empty = document.createElement('p');
  empty.className = 'empty-state';
  empty.textContent = message;
  container.append(empty);
}

function renderPublicLookupMessage(message: string): void {
  setText('public-lookup-status', message);
  renderEmpty('public-lookup-results', message);
}

function updateLookupAvailability(): void {
  setText(
    'lookup-availability',
    publicLookupsEnabled
      ? 'Passive A/AAAA DNS and registrable-domain RDAP checks are enabled. Results may be unavailable for private, reserved, or subdomain hosts; TLS certificate details are not exposed by the browser extension API.'
      : 'Passive public DNS and registration lookups are off. TLS certificate details are not exposed by the browser extension API.',
  );
}

function renderPublicLookupResults(response: PublicLookupResponse): void {
  const results = response.results ?? [];
  publicLookupResults = results;
  const container = $('public-lookup-results');
  container.replaceChildren();
  for (const result of results) {
    const dns = result.dns.status === 'RESOLVED'
      ? `Resolved: ${result.dns.ipv4_records} IPv4 and ${result.dns.ipv6_records} IPv6 record(s)`
      : `DNS: ${result.dns.status}`;
    const registration = result.registration.age_days !== null
      ? `Registration age for ${result.registration.queried_domain ?? result.registrable_domain ?? result.hostname}: ${result.registration.age_days} day(s) · registered ${result.registration.registered_at ? new Date(result.registration.registered_at).toLocaleDateString() : 'date unavailable'}`
      : result.registration.status === 'NO_RECORD'
        ? `RDAP has no record for ${result.registration.queried_domain ?? result.registrable_domain ?? result.hostname}; no age inferred.`
        : result.registration.status === 'FOUND'
          ? 'RDAP record found, but no registration date was disclosed.'
          : 'Registration date: UNAVAILABLE';
    const privateAddress = result.dns.private_address_records > 0
      ? ` · ${result.dns.private_address_records} private/reserved address record(s)`
      : '';
    const registry = result.registration.registry_host ? ` · RDAP: ${result.registration.registry_host}` : '';
    appendRow(
      container,
      result.hostname,
      `${dns}${privateAddress} · ${registration}${registry} · checked ${displayTime(result.checked_at)}`,
    );
  }
  if (!results.length) renderEmpty('public-lookup-results', 'No eligible public hostnames were available for lookup.');
  const omitted = response.omitted_count ?? 0;
  setText(
    'public-lookup-status',
    `Public hostname lookups enabled · ${results.length} host(s) checked${omitted ? ` · ${omitted} skipped (private, reserved, or over the per-refresh limit)` : ''}.`,
  );
}

async function refreshPublicLookups(hostnames: string[]): Promise<void> {
  if (!publicLookupsEnabled) {
    publicLookupRequestId++;
    publicLookupResults = [];
    publicLookupSignature = '';
    renderPublicLookupMessage('Public lookups are off. No hostname has been sent to an external provider.');
    return;
  }
  const uniqueHosts = [...new Set(hostnames)].sort();
  const signature = uniqueHosts.join(',');
  if (!signature) {
    publicLookupRequestId++;
    publicLookupSignature = '';
    publicLookupResults = [];
    renderPublicLookupMessage('No observed hostname is available for public lookup.');
    return;
  }
  if (signature === publicLookupSignature) return;
  publicLookupSignature = signature;
  const requestId = ++publicLookupRequestId;
  publicLookupResults = [];
  setText('public-lookup-status', `Querying passive public records for up to ${Math.min(uniqueHosts.length, 12)} observed hostname(s)…`);
  renderEmpty('public-lookup-results', 'Waiting for DNS and RDAP responses.');

  try {
    const response = await chrome.runtime.sendMessage({
      type: 'ENRICH_PUBLIC_DOMAINS',
      hostnames: uniqueHosts,
    }) as PublicLookupResponse | undefined;
    if (requestId !== publicLookupRequestId) return;
    if (!response) throw new Error(extensionCommunicationError());
    if (!response.ok) throw new Error(response.error ?? 'Public domain lookup was rejected.');
    renderPublicLookupResults(response);
  } catch (error) {
    if (requestId !== publicLookupRequestId) return;
    publicLookupResults = [];
    publicLookupSignature = '';
    renderPublicLookupMessage(extensionCommunicationError(error));
  }
}

function resetView(message: string): void {
  liveBadge.dataset.state = 'unavailable';
  liveBadge.textContent = 'DATA UNAVAILABLE';
  setText('status-title', 'No live investigation data');
  setText('status-summary', message);
  setText('current-origin', 'No web tab selected');
  setText('protection-tag', 'NO ENFORCEMENT RECORDED');
  for (const id of ['metric-hosts', 'metric-redirects', 'metric-link-findings', 'metric-forms']) setText(id, '—');
  setText('finding-count', 'Live evidence only');
  renderEmpty('finding-list', message);
  renderEmpty('domain-list', 'No origin evidence available.');
  renderEmpty('redirect-list', 'No redirect evidence available.');
  renderEmpty('link-findings', 'No link scan data available.');
  renderEmpty('timeline-list', 'No event data available.');
  $('evidence-grid').replaceChildren();
  $('protection-details').replaceChildren();
  observedHosts = [];
  publicLookupRequestId++;
  publicLookupResults = [];
  publicLookupSignature = '';
  renderPublicLookupMessage('Select a browser tab to see its public lookup status.');
}

function addDetailCard(container: HTMLElement, heading: string, lines: string[]): void {
  const card = document.createElement('article');
  card.className = 'detail-card';
  const title = document.createElement('h4');
  title.textContent = heading;
  card.append(title);
  for (const line of lines) {
    const paragraph = document.createElement('p');
    paragraph.textContent = line;
    card.append(paragraph);
  }
  container.append(card);
}

function displayTime(timestamp: number): string {
  return Number.isFinite(timestamp) ? new Date(timestamp).toLocaleTimeString() : 'Time unavailable';
}

function extensionCommunicationError(error?: unknown): string {
  if (!chrome.runtime?.id) {
    return 'Open this report from the installed Threat Detector extension, not from a file copy.';
  }
  const message = error instanceof Error ? error.message : '';
  if (/receiving end|could not establish connection|message port closed/i.test(message)) {
    return 'Threat Detector background did not respond. Reload the extension at chrome://extensions, then reopen this report.';
  }
  return message || 'Threat Detector could not read browser data.';
}

function reportIsEnforced(data: TabInvestigation): boolean {
  const reportOutcome = data.report?.outcome;
  const runtimeOutcome = data.agent_runtime?.enforcement_outcome;
  return [
    'WARNING_DISPLAYED',
    'SUBMIT_EVENT_CANCELLED',
    'SESSION_RULE_INSTALLED',
    'TAB_REDIRECTED_TO_INTERSTITIAL',
  ].includes(String(reportOutcome)) || [
    'WARNING_DISPLAYED',
    'SUBMIT_EVENT_CANCELLED',
    'SESSION_RULE_INSTALLED',
    'TAB_REDIRECTED_TO_INTERSTITIAL',
  ].includes(String(runtimeOutcome));
}

function renderInvestigation(data: TabInvestigation): void {
  if (!data.ok) {
    resetView(data.error ?? 'The selected tab could not be read.');
    return;
  }
  liveBadge.dataset.state = 'live';
  liveBadge.textContent = 'LIVE BROWSER DATA';
  updatedAt.textContent = `Updated ${new Date().toLocaleTimeString()}`;

  const origin = safeOrigin(data.tab.origin);
  setText('current-origin', origin ?? 'Web origin unavailable');
  const report = data.report;
  const runtime = data.agent_runtime;
  const linkScan = data.link_scan;
  const events = data.events ?? [];
  const redirects = events
    .filter(event => event.event_type === 'REDIRECT_OBSERVED')
    .sort((left, right) => left.timestamp_ms - right.timestamp_ms);
  const formDestinations = report?.form_destinations ?? [];

  setText('status-title', report ? `${report.risk} risk assessment` : 'No risk assessment recorded');
  updateLookupAvailability();
  setText(
    'status-summary',
    report
      ? `${report.action} recommendation · ${report.confidence} evidence confidence · ${report.decision_source.replaceAll('_', ' ').toLowerCase()}`
      : 'The selected page has no current risk report; observations may still be available below.',
  );
  const enforced = reportIsEnforced(data);
  setText('protection-tag', enforced ? `ENFORCED · ${runtime?.enforcement_outcome ?? report?.outcome}` : `NOT ENFORCED · ${report?.action ?? 'NO DECISION'}`);

  const origins = new Set<string>();
  const addOrigin = (value: unknown) => {
    const safe = safeOrigin(value);
    if (safe) origins.add(safe);
  };
  addOrigin(origin);
  for (const event of events) {
    addOrigin(event.frame_origin);
    addOrigin(event.target_origin);
    addOrigin(event.destination_origin);
    addOrigin(event.initiator_origin);
  }
  for (const value of report?.destinations ?? []) addOrigin(value);
  for (const finding of linkScan?.findings ?? []) {
    for (const host of [finding.target_host, finding.redirect_host]) {
      if (typeof host === 'string') addOrigin(`https://${host}`);
    }
  }
  for (const destination of formDestinations) {
    addOrigin(destination.page_origin);
    addOrigin(destination.target_origin);
  }
  setText('metric-hosts', String(new Set([...origins].map(value => hostFor(value)).filter(Boolean)).size));
  setText('metric-redirects', String(redirects.length));
  setText('metric-link-findings', linkScan ? String(linkScan.finding_count) : '0');
  setText('metric-forms', String(formDestinations.length));
  observedHosts = [...origins].map(value => hostFor(value)).filter((host): host is string => host !== null);
  void refreshPublicLookups(observedHosts);
  setText(
    'finding-count',
    `${(report?.decision_reasons.length ?? 0) + (linkScan?.finding_count ?? 0)} recorded item(s)`,
  );

  const findings = $('finding-list');
  findings.replaceChildren();
  const findingLines = [
    ...(report?.decision_reasons ?? []).map(reason => `Assessment: ${reason}`),
    ...(report?.positive_evidence ?? []).map(reason => `Observed evidence: ${reason}`),
    ...(report?.contradictions ?? []).map(reason => `Counter-evidence: ${reason}`),
  ];
  if (linkScan) {
    findingLines.push(`${linkScan.known_malicious_count} exact known-threat link match(es); ${linkScan.finding_count} total link review finding(s).`);
    if (!linkScan.complete) findingLines.push('Link scan incomplete: some page frames or links were not available.');
  }
  if (data.coverage?.incomplete) findingLines.push(`Event capture incomplete: ${data.coverage.dropped_events} event(s) were dropped.`);
  for (const line of findingLines.slice(0, 100)) appendRow(findings, line, '');
  if (findings.childElementCount === 0) renderEmpty('finding-list', 'No significant threat finding has been recorded for this tab.');

  const domainList = $('domain-list');
  domainList.replaceChildren();
  [...origins].sort().forEach((value, index) => {
    const host = hostFor(value);
    if (host) {
      const registrableDomain = getRegistrableDomain(host);
      appendRow(
        domainList,
        `${index + 1}. ${host}`,
        `${value} · registrable site: ${registrableDomain ?? 'unavailable'}`,
      );
    }
  });
  if (!origins.size) renderEmpty('domain-list', 'No origin evidence recorded yet.');

  const redirectList = $('redirect-list');
  redirectList.replaceChildren();
  redirects.forEach((event, index) => {
    const source = safeOrigin(event.frame_origin) ?? safeOrigin(event.initiator_origin) ?? 'Source unavailable';
    const target = safeOrigin(event.destination_origin) ?? safeOrigin(event.target_origin) ?? 'Target unavailable';
    const sourceSite = getRegistrableDomain(hostFor(source));
    const targetSite = getRegistrableDomain(hostFor(target));
    const relation = sourceSite && targetSite
      ? sourceSite === targetSite ? 'same registrable site' : 'registrable site changed'
      : 'site relation unknown';
    appendRow(redirectList, `${index + 1}. Redirect observed`, `${source} → ${target} · ${relation} · ${displayTime(event.timestamp_ms)}`);
  });
  if (!redirects.length) renderEmpty('redirect-list', 'No redirect events recorded for this document. This does not prove that no redirect occurred before capture.');

  const linkFindings = $('link-findings');
  linkFindings.replaceChildren();
  for (const finding of linkScan?.findings ?? []) {
    const hosts = [finding.target_host, finding.redirect_host].filter((host): host is string => typeof host === 'string' && /^[a-z0-9.-]+$/i.test(host));
    const summary = `${finding.kind ?? 'Link'} · ${finding.reputation ?? 'UNKNOWN'}${finding.redirect_relation ? ` · ${finding.redirect_relation}` : ''}`;
    appendRow(linkFindings, hosts.length ? hosts.join(' → ') : 'Host not available', summary);
  }
  if (!linkFindings.childElementCount) renderEmpty('link-findings', linkScan ? `Scanned ${linkScan.scanned_count} link(s); no findings recorded${linkScan.complete ? '.' : ' (scan incomplete).'}` : 'No link scan data is available.');

  const evidence = $('evidence-grid');
  evidence.replaceChildren();
  addDetailCard(evidence, 'Risk assessment', [
    `Risk: ${report?.risk ?? 'UNKNOWN'}; threat class: ${report?.threatLevel ?? 'not assessed'}.`,
    `Evidence confidence: ${report?.confidence ?? 'not available'} (${report?.confidence_kind ?? 'unknown basis'}).`,
    `Model: ${report?.model_id ?? 'unavailable'}; provenance: ${report?.model_provenance ?? 'unavailable'}${report?.model_calibrated ? ' (calibrated)' : ' (not calibrated)'}.`,
  ]);
  addDetailCard(evidence, 'Browser event coverage', [
    `${events.length} sanitized event(s) returned; ${data.coverage?.dropped_events ?? 0} dropped event(s).`,
    `Collection status: ${data.coverage?.incomplete ? 'incomplete' : 'no loss reported'}.`,
    'Only origins and structural event metadata are displayed; page content and form values are excluded.',
  ]);
  addDetailCard(evidence, 'Link scan coverage', [
    linkScan ? `${linkScan.scanned_count} scanned; ${linkScan.hidden_count} hidden; ${linkScan.complete ? 'complete' : 'incomplete'}.` : 'No link scan report available.',
    linkScan ? `${linkScan.same_host_count} same-host and ${linkScan.cross_host_count} cross-host links; ${linkScan.cross_host_redirect_count} cross-host link redirects.` : 'Link scan counts unavailable.',
  ]);
  addDetailCard(evidence, 'Unavailable evidence', [
    'Email sender identity and SPF/DKIM/DMARC: not available from webpage capture.',
    publicLookupsEnabled
      ? 'DNS A/AAAA and registrable-domain registration dates are passively queried; no live TLS certificate or external hostname reputation lookup is available.'
      : 'Public DNS and registration data are off until explicitly enabled; no live TLS certificate or external hostname reputation lookup is available.',
    'OpenPhish threat matching uses the locally stored community feed; page and email URLs are not sent to the feed provider.',
    'Registrable-domain relationships are not inferred from hostnames alone.',
  ]);

  const protection = $('protection-details');
  protection.replaceChildren();
  addDetailCard(protection, 'Decision', [
    `Requested action: ${runtime?.requested_action ?? report?.action ?? 'none recorded'}.`,
    `Effective action: ${runtime?.effective_action ?? report?.action ?? 'none recorded'}.`,
    `Enforcement outcome: ${runtime?.enforcement_outcome ?? report?.outcome ?? 'none recorded'}.`,
  ]);
  addDetailCard(protection, 'Enforcement state', [
    enforced ? 'A browser warning, canceled submission, session block, or interstitial outcome was recorded.' : 'No enforcing action is recorded. A risk recommendation by itself is not a block.',
    `Automatic block authorization: ${runtime?.automatic_block_authorized === true ? 'yes' : runtime ? 'no' : 'not available'}.`,
  ]);

  const timeline = $('timeline-list');
  timeline.replaceChildren();
  for (const event of [...events].sort((a, b) => a.timestamp_ms - b.timestamp_ms).slice(-200)) {
    const item = document.createElement('li');
    const time = document.createElement('span');
    time.className = 'time';
    time.textContent = displayTime(event.timestamp_ms);
    const description = document.createElement('span');
    const destination = safeOrigin(event.destination_origin) ?? safeOrigin(event.target_origin);
    description.textContent = `${event.event_type.replaceAll('_', ' ')}${destination ? ` · ${destination}` : ''}${event.sensitive_type ? ` · ${event.sensitive_type}` : ''}`;
    item.append(time, description);
    timeline.append(item);
  }
  if (!timeline.childElementCount) renderEmpty('timeline-list', 'No events recorded for this document yet.');
}

async function loadSelectedTab(options: { requestScan?: boolean } = {}): Promise<void> {
  if (selectedTabId === null) {
    resetView('Open or select an HTTP/HTTPS browser tab to see its live investigation.');
    return;
  }
  rescanButton.disabled = true;
  try {
    let scanWarning = '';
    if (options.requestScan) {
      try {
        await chrome.tabs.sendMessage(selectedTabId, { type: 'REQUEST_COLLECTION' });
        await new Promise(resolve => setTimeout(resolve, 400));
      } catch {
        scanWarning = 'Rescan unavailable; showing existing observations.';
      }
    }
    const response = await chrome.runtime.sendMessage({
      type: 'GET_TAB_INVESTIGATION',
      tabId: selectedTabId,
    }) as TabInvestigation | undefined;
    if (!response) throw new Error(extensionCommunicationError());
    renderInvestigation(response);
    if (scanWarning) updatedAt.textContent = scanWarning;
  } catch (error) {
    resetView(extensionCommunicationError(error));
  } finally {
    rescanButton.disabled = false;
  }
}

async function refreshTabList(preferredTabId?: number, requestScan = false): Promise<void> {
  try {
    const response = await chrome.runtime.sendMessage({ type: 'LIST_INVESTIGATION_TABS' }) as {
      ok: boolean;
      tabs?: InvestigationTab[];
      error?: string;
    } | undefined;
    if (!response) throw new Error(extensionCommunicationError());
    if (!response.ok || !response.tabs) throw new Error(response.error ?? 'Could not list browser tabs.');
    tabs = response.tabs;
    const queryValue = new URLSearchParams(location.search).get('returnTab');
    const queryReturnTab = queryValue === null ? undefined : Number(queryValue);
    const priorSelection = preferredTabId ?? selectedTabId ??
      (queryReturnTab !== undefined && Number.isInteger(queryReturnTab) && queryReturnTab >= 0 ? queryReturnTab : undefined);
    tabPicker.replaceChildren();
    for (const tab of tabs) {
      if (tab.origin === null || tab.origin === undefined) continue;
      const option = document.createElement('option');
      option.value = String(tab.tab_id);
      option.textContent = `${hostFor(tab.origin) ?? tab.origin}${tab.active ? ' · active' : ''}`;
      tabPicker.append(option);
    }
    const selection = tabs.find(tab => tab.tab_id === priorSelection) ?? tabs.find(tab => tab.active) ?? tabs[0];
    selectedTabId = selection?.tab_id ?? null;
    if (!selection) {
      const option = document.createElement('option');
      option.value = '';
      option.textContent = 'No open HTTP/HTTPS tabs';
      tabPicker.append(option);
      tabPicker.value = '';
      resetView('No open HTTP/HTTPS browser tab is currently available.');
      return;
    }
    tabPicker.value = String(selection.tab_id);
    await loadSelectedTab({ requestScan });
  } catch (error) {
    resetView(extensionCommunicationError(error));
  }
}

function setView(view: string): void {
  document.querySelectorAll<HTMLButtonElement>('.view-tab').forEach(button => {
    const selected = button.dataset.view === view;
    button.setAttribute('aria-selected', String(selected));
  });
  document.querySelectorAll<HTMLElement>('.view-panel').forEach(panel => {
    panel.hidden = panel.dataset.panel !== view;
  });
}

tabPicker.addEventListener('change', () => {
  const parsed = Number(tabPicker.value);
  selectedTabId = Number.isInteger(parsed) ? parsed : null;
  void loadSelectedTab({ requestScan: true });
});

rescanButton.addEventListener('click', () => void loadSelectedTab({ requestScan: true }));

document.querySelectorAll<HTMLButtonElement>('.view-tab').forEach(button => {
  button.addEventListener('click', () => {
    if (button.dataset.view) setView(button.dataset.view);
  });
});

chrome.tabs.onActivated.addListener(({ tabId }) => {
  if (tabs.some(tab => tab.tab_id === tabId)) {
    selectedTabId = tabId;
    tabPicker.value = String(tabId);
    void loadSelectedTab();
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.url || changeInfo.status === 'complete') {
    void refreshTabList(tabId === selectedTabId ? tabId : undefined);
  }
});

chrome.tabs.onRemoved.addListener(tabId => {
  if (tabId === selectedTabId) selectedTabId = null;
  void refreshTabList();
});

chrome.storage.onChanged.addListener((_changes, areaName) => {
  if (areaName === 'local' && Object.hasOwn(_changes, 'public-domain-lookups-enabled')) {
    publicLookupsEnabled = _changes['public-domain-lookups-enabled'].newValue === true;
    publicLookupsToggle.checked = publicLookupsEnabled;
    publicLookupSignature = '';
    updateLookupAvailability();
    void loadSelectedTab();
    return;
  }
  if (areaName !== 'session' || selectedTabId === null) return;
  if (storageTimer) clearTimeout(storageTimer);
  storageTimer = setTimeout(() => {
    void loadSelectedTab();
  }, 350);
});

publicLookupsToggle.addEventListener('change', async () => {
  const enabled = publicLookupsToggle.checked;
  try {
    await chrome.storage.local.set({ 'public-domain-lookups-enabled': enabled });
    publicLookupsEnabled = enabled;
    publicLookupSignature = '';
    if (!enabled) publicLookupRequestId++;
    updateLookupAvailability();
    await loadSelectedTab();
  } catch {
    publicLookupsToggle.checked = publicLookupsEnabled;
    renderPublicLookupMessage('Could not save the public lookup setting; no new query was started.');
  }
});

void chrome.storage.local.get('public-domain-lookups-enabled').then(result => {
  publicLookupsEnabled = result['public-domain-lookups-enabled'] === true;
  publicLookupsToggle.checked = publicLookupsEnabled;
  updateLookupAvailability();
  if (publicLookupsEnabled) void refreshPublicLookups(observedHosts);
  else renderPublicLookupMessage('Public lookups are off. No hostname has been sent to an external provider.');
}).catch(() => {
  renderPublicLookupMessage('Could not read the public lookup setting; external queries remain off.');
});

function scheduleActiveTabRefresh(tabId?: number, requestScan = false): void {
  if (refreshTimer) clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => void refreshTabList(tabId, requestScan), 150);
}

document.getElementById('export-report')?.addEventListener('click', async () => {
  if (selectedTabId === null) return;
  try {
    const data = await chrome.runtime.sendMessage({
      type: 'GET_TAB_INVESTIGATION',
      tabId: selectedTabId,
    }) as TabInvestigation | undefined;
    if (!data) throw new Error(extensionCommunicationError());
    if (!data.ok) throw new Error(data.error ?? 'No investigation available for export.');
    const sanitized = {
      schema_version: 'live-investigation-redacted-1',
      captured_at: new Date().toISOString(),
      tab: { origin: safeOrigin(data.tab.origin) },
      assessment: data.report ? {
        risk: data.report.risk,
        threat_level: data.report.threatLevel,
        confidence: data.report.confidence,
        action: data.report.action,
        outcome: data.report.outcome,
        decision_reasons: data.report.decision_reasons,
        positive_evidence: data.report.positive_evidence,
        contradictions: data.report.contradictions,
        destinations: data.report.destinations.map(value => safeOrigin(value)).filter(Boolean),
        forms: data.report.form_destinations.map(form => ({
          page_origin: safeOrigin(form.page_origin),
          target_origin: safeOrigin(form.target_origin),
          status: form.status,
          sensitive_types: form.sensitive_types,
        })),
      } : null,
      link_scan: data.link_scan ? {
        scanned_count: data.link_scan.scanned_count,
        hidden_count: data.link_scan.hidden_count,
        same_host_count: data.link_scan.same_host_count,
        cross_host_count: data.link_scan.cross_host_count,
        same_host_redirect_count: data.link_scan.same_host_redirect_count,
        cross_host_redirect_count: data.link_scan.cross_host_redirect_count,
        finding_count: data.link_scan.finding_count,
        known_malicious_count: data.link_scan.known_malicious_count,
        complete: data.link_scan.complete,
        findings: data.link_scan.findings.map(finding => ({
          target_host: finding.target_host,
          redirect_host: finding.redirect_host,
          redirect_relation: finding.redirect_relation,
          reputation: finding.reputation,
          reasons: finding.reasons,
        })),
      } : null,
      protection: data.agent_runtime ? {
        requested_action: data.agent_runtime.requested_action,
        effective_action: data.agent_runtime.effective_action,
        enforcement_outcome: data.agent_runtime.enforcement_outcome,
        automatic_block_authorized: data.agent_runtime.automatic_block_authorized,
      } : { outcome: data.report?.outcome ?? 'NO_RECORDED_OUTCOME' },
      events: data.events.map(event => ({
        event_type: event.event_type,
        timestamp_ms: event.timestamp_ms,
        frame_id: event.frame_id,
        request_type: event.request_type,
        frame_origin: safeOrigin(event.frame_origin),
        target_origin: safeOrigin(event.target_origin),
        destination_origin: safeOrigin(event.destination_origin),
        initiator_origin: safeOrigin(event.initiator_origin),
        sensitive_type: event.sensitive_type,
        interaction_type: event.interaction_type,
      })),
      public_domain_intelligence: publicLookupsEnabled ? publicLookupResults : null,
      coverage: data.coverage,
      unavailable: [
        'email sender and SPF/DKIM/DMARC authentication',
        'live TLS certificate details (not exposed by the browser extension API)',
        'external hostname reputation beyond local OpenPhish indicator matches',
        ...(!publicLookupsEnabled ? ['public DNS and domain registration lookups (opt-in is off)'] : []),
      ],
    };
    const blob = new Blob([JSON.stringify(sanitized, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'threat-detector-investigation-redacted.json';
    link.click();
    URL.revokeObjectURL(url);
  } catch (error) {
    updatedAt.textContent = error instanceof Error ? error.message : 'Export failed.';
  }
});

document.getElementById('return-to-safety')?.addEventListener('click', async () => {
  if (selectedTabId === null) return;
  try {
    const currentTab = await chrome.tabs.getCurrent();
    if (currentTab?.id === undefined) throw new Error('Current report tab is unavailable.');
    await chrome.tabs.update(selectedTabId, { active: true });
    await chrome.tabs.remove(currentTab.id);
  } catch {
    updatedAt.textContent = 'Could not return to the selected browser tab.';
  }
});

chrome.tabs.onCreated.addListener(() => scheduleActiveTabRefresh());
scheduleActiveTabRefresh(undefined, true);
