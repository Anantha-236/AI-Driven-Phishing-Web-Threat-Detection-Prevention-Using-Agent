import { installTypedEvents } from "./typed-events";
installTypedEvents();
import { createExtensionMessage, isSchemaV3EvidenceCollection } from "../messaging/index";
import { runDetectionPipeline, DetectionResult } from "../core/enforcement";
import { installThreatBlocking } from '../core/enforcement';
const protection = installThreatBlocking();
import { ServiceWorkerOnnxAdapter } from "../core/service-worker-onnx-adapter";
import { FeatureVector, ModelResult } from "../core/schema/types";
import { safeOrigin } from "../core/tsfeg";
import type { EventSecurityReport } from '../core/assessment';
import { analyzeLinkTarget } from '../core/link-analysis';
import type { PageLinkCandidate } from '../content/link-scanner';
import { getApiBaseUrl } from '../core/backend-config';

function isPageLinkCandidate(value: unknown): value is PageLinkCandidate {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const candidate = value as Record<string, unknown>;
  return typeof candidate.href === 'string' && candidate.href.length <= 4096 &&
    Number.isInteger(candidate.index) && typeof candidate.kind === 'string' &&
    candidate.kind.length <= 40 && typeof candidate.hidden === 'boolean';
}

function createObservationPayload(evidence: any, detection: DetectionResult) {
  return {
    schemaVersion: evidence.schemaVersion,
    collectionId: evidence.collectionId,
    timestamp: evidence.timestamp,
    deviceId: evidence.deviceId || "",
    devicePlatform: "",
    page: {
      id: evidence.page.id,
      url: evidence.page.url,
      domain: evidence.page.domain,
      title: "",
      formIds: evidence.page.formIds,
      scriptCount: evidence.page.scriptCount,
      isHTTPS: evidence.page.isHTTPS,
      privacyPolicyUrl: evidence.page.privacyPolicyUrl || "",
      termsUrl: evidence.page.termsUrl || "",
    },
    forms: evidence.forms.map((form: any) => ({
      id: form.id,
      action: form.action,
      isCrossDomain: form.isCrossDomain,
      method: form.method,
      inputIds: form.inputIds,
      hasPasswordField: form.hasPasswordField,
      hasOtpField: form.hasOtpField,
      autocompleteAttributes: [],
      detectedDataTypes: form.detectedDataTypes || [],
      target: "",
    })),
    inputs: evidence.inputs.map((input: any) => ({
      id: input.id,
      inputType: input.inputType,
      name: "",
      idAttribute: "",
      autocomplete: "",
      isPassword: input.isPassword,
      isOtp: input.isOtp,
      detectedDataTypes: input.detectedDataTypes || [],
      isRequired: Boolean(input.isRequired),
    })),
    scripts: evidence.scripts.map((script: any) => ({
      id: script.id,
      src: script.src || null,
      isInline: Boolean(script.isInline),
      isCrossDomain: Boolean(script.isCrossDomain),
    })),
    requests: evidence.requests.map((request: any) => ({
      id: request.id,
      url: request.url,
      method: request.method,
      isCrossDomain: Boolean(request.isCrossDomain),
    })),
    requestedDataTypes: evidence.requestedDataTypes || [],
    threatLevel: detection.threat.threatLevel,
    modelScore: detection.modelResult.rawScore,
    policyAction: detection.policy.action,
  };
}

async function persistObservationToBackend(evidence: any, detection: DetectionResult): Promise<void> {
  const payload = createObservationPayload(evidence, detection);
  const backendUrl = `${await getApiBaseUrl()}/api/v1/observations`;

  try {
    const response = await fetch(backendUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const result = await response.json();
    console.log("[CAPSTONE-1] Observation persisted to backend", result);
  } catch (error) {
    const details = error instanceof Error ? error.message : String(error);
    console.warn("[CAPSTONE-1] Backend persistence unavailable; local decision preserved.", details);
  }
}

console.log("[CAPSTONE-1] Service Worker initializing...");

const adapter = new ServiceWorkerOnnxAdapter();
let isAdapterLoaded = false;

function requestCollectionForTab(tabId: number | undefined): void {
  if (typeof tabId !== "number") return;

  chrome.tabs.sendMessage(tabId, { type: "REQUEST_COLLECTION" }, () => {
    if (chrome.runtime.lastError) {
      // Ignore pages without a CAPSTONE content script or where the tab is still loading.
    }
  });
}

// Fallback rule-based adapter if ONNX is loading or unavailable
const fallbackAdapter = {
  infer: async (features: FeatureVector): Promise<ModelResult> => {
    const score =
      (features.has_password_field ? 0.35 : 0) +
      (features.has_otp_field ? 0.25 : 0) +
      (features.cross_domain_form ? 0.35 : 0) +
      (features.brand_impersonation_indicator ? 0.3 : 0);

    return {
      rawScore: Math.min(score, 0.99),
      inferenceLatencyMs: 1,
      runtimeUsed: "service-worker",
      modelId: "rule-fallback-v1.1",
    };
  },
};

// Attempt to load model at startup
void adapter.loadFromRuntimeUrl()
  .then(() => {
    isAdapterLoaded = true;
    console.log("[CAPSTONE-1] Service Worker ONNX model loaded successfully");
  })
  .catch((err) => {
    console.warn("[CAPSTONE-1] ONNX load notice (will use deterministic engine until ready):", err);
  });

chrome.runtime.onInstalled.addListener(() => {
  console.log("[CAPSTONE-1] Extension installed/updated");
});

chrome.tabs.onActivated.addListener((activeInfo) => {
  requestCollectionForTab(activeInfo.tabId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if ((changeInfo.status === "complete" || changeInfo.url) && tab.url) {
    requestCollectionForTab(tabId);
  }
});

void chrome.tabs.query({}).then(tabs => {
  for (const tab of tabs) requestCollectionForTab(tab.id);
}).catch(error => {
  console.warn('[CAPSTONE-1] Existing tabs could not be queued for initial collection:', error);
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  try {
    const runtimeMessage = message as { type?: string; payload?: unknown };

    if (runtimeMessage.type === 'PAGE_LINK_SCAN') {
      const tabId = _sender.tab?.id;
      const frameId = _sender.frameId;
      const documentId = _sender.documentId;
      const scan = message as {
        revision?: number;
        scanned_count?: number;
        hidden_count?: number;
        complete?: boolean;
        links?: unknown;
      };
      const revision = scan.revision;
      const scannedCount = scan.scanned_count;
      const hiddenCount = scan.hidden_count;
      const links = Array.isArray(scan.links) ? scan.links : null;

      if (typeof tabId !== 'number' || typeof frameId !== 'number' ||
        typeof documentId !== 'string' || typeof revision !== 'number' ||
        !Number.isInteger(revision) || typeof scannedCount !== 'number' ||
        !Number.isInteger(scannedCount) || scannedCount < 0 ||
        typeof hiddenCount !== 'number' || !Number.isInteger(hiddenCount) ||
        hiddenCount < 0 || typeof scan.complete !== 'boolean' || !links ||
        links.length > 5000 || !links.every(isPageLinkCandidate)) {
        sendResponse({ ok: false });
        return false;
      }
      const candidates = links as PageLinkCandidate[];

      const pageOrigin = safeOrigin(_sender.origin || _sender.url);
      if (!pageOrigin) {
        sendResponse({ ok: false });
        return false;
      }

      void (async () => {
        const currentFrame = await chrome.webNavigation.getFrame({ tabId, frameId }).catch(() => null);
        if (currentFrame?.documentId !== documentId) {
          sendResponse({ ok: true, ignored: 'stale-document' });
          return;
        }

        const analyzed = candidates.map(link => ({
          link,
          analysis: analyzeLinkTarget(link.href, pageOrigin),
        }));
        const lookupUrls = [...new Set(analyzed.flatMap(item => item.analysis.lookupUrls))];
        const reputation = await protection.lookupMany(lookupUrls);
        const statuses = new Map(lookupUrls.map((url, index) => [url, reputation[index]?.status]));

        const allFindings = analyzed.flatMap(({ link, analysis }) => {
          const knownMatch = analysis.lookupUrls.some(url => statuses.get(url) === 'KNOWN_MALICIOUS');
          const reasons = [...analysis.reasons];
          if (link.hidden) reasons.push('HIDDEN_LINK');
          if (knownMatch) reasons.unshift('KNOWN_MALICIOUS_INDICATOR');

          if (!reasons.length) return [];
          return [{
            index: link.index,
            kind: link.kind,
            hidden: link.hidden,
            target_host: analysis.targetHost,
            same_host_as_page: analysis.sameHostAsPage,
            redirect_host: analysis.redirectTargetHost,
            redirect_relation: analysis.redirectRelation,
            reputation: knownMatch
              ? 'KNOWN_MALICIOUS'
              : analysis.lookupUrls.some(url => statuses.get(url) === 'UNAVAILABLE')
                ? 'UNAVAILABLE'
                : 'NO_MATCH',
            reasons: [...new Set(reasons)],
          }];
        });
        const findings = allFindings.slice(0, 100);

        const sameHostCount = analyzed.filter(item =>
          item.analysis.targetHost && item.analysis.pageHost &&
          item.analysis.targetHost === item.analysis.pageHost
        ).length;
        const crossHostCount = analyzed.filter(item =>
          item.analysis.targetHost && item.analysis.pageHost &&
          item.analysis.targetHost !== item.analysis.pageHost
        ).length;
        const crossHostRedirectCount = analyzed.filter(item =>
          item.analysis.redirectRelation === 'CROSS_HOST'
        ).length;
        const sameHostRedirectCount = analyzed.filter(item =>
          item.analysis.redirectRelation === 'SAME_HOST'
        ).length;
        const key = `link-scan:${tabId}:${frameId}`;
        const previous = (await chrome.storage.session.get(key))[key];
        if (previous?.document_id === documentId && previous.revision > revision) {
          sendResponse({ ok: true, ignored: 'stale-revision' });
          return;
        }

        await chrome.storage.session.set({
          [key]: {
            revision,
            document_id: documentId,
            frame_id: frameId,
            page_host: new URL(pageOrigin).hostname,
            scanned_count: scannedCount,
            hidden_count: hiddenCount,
            complete: scan.complete,
            same_host_count: sameHostCount,
            cross_host_count: crossHostCount,
            same_host_redirect_count: sameHostRedirectCount,
            cross_host_redirect_count: crossHostRedirectCount,
            finding_count: allFindings.length,
            known_malicious_count: allFindings.filter(
              finding => finding.reputation === 'KNOWN_MALICIOUS',
            ).length,
            findings,
            updated_at: Date.now(),
          },
        });

        const malicious = allFindings.some(finding => finding.reputation === 'KNOWN_MALICIOUS');
        const needsReview = allFindings.some(finding =>
          finding.reasons.some(reason => reason !== 'SAME_HOST_REDIRECT')
        );
        if (chrome.action) {
          const currentMainFrame = await chrome.webNavigation.getFrame({ tabId, frameId: 0 }).catch(() => null);
          const currentReport = (await chrome.storage.session.get(`security-report:${tabId}`))[`security-report:${tabId}`] as EventSecurityReport | undefined;
          const pageThreat = currentReport && currentMainFrame?.documentId === currentReport.document_id
            ? currentReport.threatLevel
            : 'insufficient_evidence';
          const effectiveThreat = malicious || pageThreat === 'malicious'
            ? 'malicious'
            : pageThreat;
          const linkReview = needsReview && effectiveThreat !== 'malicious';
          const badgeText = effectiveThreat === 'malicious'
            ? 'RISK'
            : linkReview
              ? 'LINK'
              : effectiveThreat === 'suspicious'
                ? 'WARN'
                : effectiveThreat === 'benign'
                  ? 'SAFE'
                  : '';
          const badgeColor = effectiveThreat === 'malicious'
            ? '#EF4444'
            : linkReview || effectiveThreat === 'suspicious'
              ? '#F59E0B'
              : '#10B981';
          const title = malicious
            ? 'CAPSTONE-1: A known malicious link was found on this page'
            : linkReview
              ? 'CAPSTONE-1: Review page link scan findings'
              : `CAPSTONE-1: Page link scan complete (${pageThreat})`;
          void chrome.action.setBadgeText({ tabId, text: badgeText });
          void chrome.action.setBadgeBackgroundColor({ tabId, color: badgeColor });
          void chrome.action.setTitle({ tabId, title });
        }
      })().then(() => sendResponse({ ok: true })).catch(error => {
        console.warn('[CAPSTONE-1] Page link analysis failed:', error);
        sendResponse({ ok: false });
      });
      return true;
    }

    if (runtimeMessage.type === 'GET_PROTECTION_STATUS' || runtimeMessage.type === 'REFRESH_PHISHING_FEED') {
      if (!_sender.url?.startsWith(chrome.runtime.getURL(''))) { sendResponse({ ok: false }); return false; }
      void (runtimeMessage.type === 'REFRESH_PHISHING_FEED' ? protection.refresh(true) : protection.status())
        .then(status => sendResponse({ ok: true, protection: status })).catch(() => sendResponse({ ok: false }));
      return true;
    }

    if (runtimeMessage.type === "EVIDENCE_COLLECTED") {
      if (!isSchemaV3EvidenceCollection(runtimeMessage.payload)) {
        sendResponse({ ok: false, error: "Invalid EvidenceCollection payload" });
        return false;
      }

      const evidence = runtimeMessage.payload;
      if (_sender.frameId !== 0) { sendResponse({ ok: true }); return false; }
      const senderTabId = _sender.tab?.id ?? null;
      console.log("[CAPSTONE-1] Evidence received from content script", evidence.collectionId, "tab", senderTabId);

      const activeAdapter = isAdapterLoaded ? adapter : fallbackAdapter;

      void runDetectionPipeline(evidence, activeAdapter)
        .then((detection) => {
          // Preserve historical snapshot telemetry, but never publish its
          // five-feature score as the current browser security decision.
          void persistObservationToBackend(evidence, detection);

          sendResponse({
            ok: true,
            schemaVersion: evidence.schemaVersion,
            telemetry_only: true,
          });
        })
        .catch((pipelineErr) => {
          console.warn("[CAPSTONE-1] Pipeline processing error:", pipelineErr);
          sendResponse({ ok: true, schemaVersion: evidence.schemaVersion, error: String(pipelineErr) });
        });

      return true; // Keep channel open for async response
    }

    if (runtimeMessage.type === "GET_LATEST_DECISION") {
      // This query is intended for extension-owned UI/status surfaces. If an
      // extension page is opened as a normal browser tab, sender.tab refers to
      // the extension page itself, not the protected page. Resolve the active
      // browser tab instead.
      if (!_sender.url?.startsWith(chrome.runtime.getURL(''))) {
        sendResponse({ ok: false, detection: null });
        return false;
      }

      void (async () => {
        const tabId = (await chrome.tabs.query({
          active: true,
          currentWindow: true,
        }))[0]?.id;

        if (tabId === undefined) {
          sendResponse({ ok: true, detection: null });
          return;
        }

        const key = `security-report:${tabId}`;
        const report: EventSecurityReport | undefined =
          (await chrome.storage.session.get(key))[key];

        const frame = await chrome.webNavigation
          .getFrame({ tabId, frameId: 0 })
          .catch(() => null);

        sendResponse({
          ok: true,
          detection:
            report && frame?.documentId === report.document_id
              ? {
                  threatLevel: report.threatLevel,
                  score: report.model_score,
                  confidence: report.confidence,
                  confidence_kind: report.confidence_kind,
                  reasons: report.decision_reasons,
                  action: report.action,
                  outcome: report.outcome,
                  domain: report.page_origin,
                  requestedDataTypes: report.requestedDataTypes,
                  decision_source: report.decision_source,
                  agent_version: report.agent_version,
                  event_seq: report.event_seq,
                }
              : null,
        });
      })().catch(() => sendResponse({ ok: false, detection: null }));

      return true;
    }

    if (runtimeMessage.type === "PING") {
      const pong = createExtensionMessage("PING", { ok: true, modelReady: isAdapterLoaded }, "service-worker", "content-script");
      sendResponse({ ok: true, message: pong });
      return false;
    }
  } catch (error) {
    const details = error instanceof Error ? error.message : "Unknown runtime message error";
    sendResponse({ ok: false, error: details });
  }

  return false;
});
