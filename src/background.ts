export interface ChainCertInfo {
  label: string;
  subject: string;
  keyAlgorithm: string;
  isP256: boolean;
}

export interface CertInfo {
  state: string;
  isP256: boolean;
  isPqc: boolean;
  chain: ChainCertInfo[];
  issuer: string;
  validFrom: number;
  validTo: number;
  isEV: boolean;
}

export interface CertInfoResponse extends CertInfo {
  url: string;
}

export interface GetCertInfoMessage {
  type: "get-cert-info";
  tabId: number;
}

const SECURE_ICON: browser._manifest.IconPath = {
  16: "icons/secure-16.png",
  32: "icons/secure-32.png",
  48: "icons/secure-48.png",
  96: "icons/secure-96.png",
  128: "icons/secure-128.png",
};

const UNSECURE_ICON: browser._manifest.IconPath = {
  16: "icons/unsecure-16.png",
  32: "icons/unsecure-32.png",
  48: "icons/unsecure-48.png",
  96: "icons/unsecure-96.png",
  128: "icons/unsecure-128.png",
};

const PQC_ICON: browser._manifest.IconPath = {
  16: "icons/pqc-16.png",
  32: "icons/pqc-32.png",
  48: "icons/pqc-48.png",
  96: "icons/pqc-96.png",
  128: "icons/pqc-128.png",
};

const OID_RSA_ENCRYPTION = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC_PUBLIC_KEY = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ED25519 = [0x2b, 0x65, 0x70];
const OID_PRIME256V1 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_SECP384R1 = [0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_SECP521R1 = [0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_ML_KEM_512 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01];
const OID_ML_KEM_768 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
const OID_ML_KEM_1024 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];

interface Tlv {
  tag: number;
  start: number;
  end: number;
}

function readTlv(der: Uint8Array, offset: number): Tlv {
  const tag = der[offset];
  const first = der[offset + 1];
  let length: number;
  let headerLen: number;
  if (first < 0x80) {
    length = first;
    headerLen = 2;
  } else {
    const numBytes = first & 0x7f;
    length = 0;
    for (let i = 0; i < numBytes; i++) {
      length = (length << 8) | der[offset + 2 + i];
    }
    headerLen = 2 + numBytes;
  }
  const start = offset + headerLen;
  return { tag, start, end: start + length };
}

function readChildren(der: Uint8Array, start: number, end: number): Tlv[] {
  const children: Tlv[] = [];
  let offset = start;
  while (offset < end) {
    const tlv = readTlv(der, offset);
    children.push(tlv);
    offset = tlv.end;
  }
  return children;
}

function bytesEqual(der: Uint8Array, start: number, end: number, expected: number[]): boolean {
  if (end - start !== expected.length) return false;
  for (let i = 0; i < expected.length; i++) {
    if (der[start + i] !== expected[i]) return false;
  }
  return true;
}

interface KeyInspection {
  keyAlgorithm: string;
  isP256: boolean;
  isMlkem: boolean;
}

const UNKNOWN_KEY: KeyInspection = { keyAlgorithm: "unknown", isP256: false, isMlkem: false };

function inspectPublicKey(rawDer: number[]): KeyInspection {
  try {
    const der = new Uint8Array(rawDer);
    const cert = readTlv(der, 0);
    const [tbsCertificate] = readChildren(der, cert.start, cert.end);
    const tbsChildren = readChildren(der, tbsCertificate.start, tbsCertificate.end);

    const hasVersion = tbsChildren[0].tag === 0xa0;
    const spki = tbsChildren[hasVersion ? 6 : 5];

    const [algorithmIdentifier] = readChildren(der, spki.start, spki.end);
    const [algorithmOid, parameters] = readChildren(
      der,
      algorithmIdentifier.start,
      algorithmIdentifier.end,
    );

    if (bytesEqual(der, algorithmOid.start, algorithmOid.end, OID_RSA_ENCRYPTION)) {
      return { keyAlgorithm: "RSA", isP256: false, isMlkem: false };
    }
    if (bytesEqual(der, algorithmOid.start, algorithmOid.end, OID_ED25519)) {
      return { keyAlgorithm: "Ed25519", isP256: false, isMlkem: false };
    }
    if (bytesEqual(der, algorithmOid.start, algorithmOid.end, OID_ML_KEM_512)) {
      return { keyAlgorithm: "ML-KEM-512", isP256: false, isMlkem: true };
    }
    if (bytesEqual(der, algorithmOid.start, algorithmOid.end, OID_ML_KEM_768)) {
      return { keyAlgorithm: "ML-KEM-768", isP256: false, isMlkem: true };
    }
    if (bytesEqual(der, algorithmOid.start, algorithmOid.end, OID_ML_KEM_1024)) {
      return { keyAlgorithm: "ML-KEM-1024", isP256: false, isMlkem: true };
    }
    if (bytesEqual(der, algorithmOid.start, algorithmOid.end, OID_EC_PUBLIC_KEY)) {
      if (bytesEqual(der, parameters.start, parameters.end, OID_PRIME256V1)) {
        return { keyAlgorithm: "ECDSA (P-256)", isP256: true, isMlkem: false };
      }
      if (bytesEqual(der, parameters.start, parameters.end, OID_SECP384R1)) {
        return { keyAlgorithm: "ECDSA (P-384)", isP256: false, isMlkem: false };
      }
      if (bytesEqual(der, parameters.start, parameters.end, OID_SECP521R1)) {
        return { keyAlgorithm: "ECDSA (P-521)", isP256: false, isMlkem: false };
      }
      return { keyAlgorithm: "ECDSA (unknown curve)", isP256: false, isMlkem: false };
    }
    return UNKNOWN_KEY;
  } catch {
    return UNKNOWN_KEY;
  }
}

function labelForChainPosition(index: number, length: number): string {
  if (index === 0) return "Leaf";
  if (index === length - 1 && length > 1) return "Root";
  return `Intermediate ${index}`;
}

function originOf(url: string): string | undefined {
  try {
    return new URL(url).origin;
  } catch {
    return undefined;
  }
}

// Certs belong to an origin (scheme+host+port), not an exact URL, so the
// cache is keyed by origin. This also keeps webRequest's fragment-less URLs
// consistent with tabs.Tab.url, which includes the fragment.
const tabOrigin = new Map<number, string>();
const originCertInfo = new Map<string, CertInfo>();

const CACHE_KEY_PREFIX = "cert:";

function persistCertInfo(origin: string, info: CertInfo): void {
  void browser.storage.session.set({ [CACHE_KEY_PREFIX + origin]: info });
}

const cacheLoaded = browser.storage.session.get(null).then((stored) => {
  for (const [key, value] of Object.entries(stored)) {
    if (key.startsWith(CACHE_KEY_PREFIX)) {
      originCertInfo.set(key.slice(CACHE_KEY_PREFIX.length), value as CertInfo);
    }
  }
});

async function resolveTabOrigin(tabId: number): Promise<string | undefined> {
  const cached = tabOrigin.get(tabId);
  if (cached !== undefined) return cached;
  try {
    const tab = await browser.tabs.get(tabId);
    return tab.url !== undefined ? originOf(tab.url) : undefined;
  } catch {
    return undefined;
  }
}

async function getInfoForTab(tabId: number): Promise<CertInfo | undefined> {
  await cacheLoaded;
  const origin = await resolveTabOrigin(tabId);
  return origin !== undefined ? originCertInfo.get(origin) : undefined;
}

const latestRequestIdForTab = new Map<number, string>();

let activeTabId: number | undefined;

type IconState = "secure" | "unsecure" | "pqc";

function iconStateFor(info: CertInfo | undefined): IconState {
  if (info?.isP256) return "unsecure";
  if (info?.isPqc) return "pqc";
  return "secure";
}

async function applyIcon(state: IconState): Promise<void> {
  const path = state === "unsecure" ? UNSECURE_ICON : state === "pqc" ? PQC_ICON : SECURE_ICON;
  const title =
    state === "unsecure"
      ? "CertCheck: P-256 certificate detected"
      : state === "pqc"
        ? "CertCheck: post-quantum (ML-KEM) key exchange"
        : "CertCheck: secure";
  await browser.action.setIcon({ path });
  await browser.action.setTitle({ title });
}

function applyIconForActiveTab(): void {
  const tabId = activeTabId;
  if (tabId === undefined) {
    void applyIcon(iconStateFor(undefined));
    return;
  }
  void getInfoForTab(tabId).then((info) => applyIcon(iconStateFor(info)));
}

async function checkTabSecurity(tabId: number, requestId: string, url: string): Promise<void> {
  const origin = originOf(url);
  if (origin === undefined) return;
  tabOrigin.set(tabId, origin);
  await cacheLoaded;

  if (originCertInfo.has(origin)) {
    if (tabId === activeTabId) applyIconForActiveTab();
    return;
  }

  try {
    const securityInfo = await browser.webRequest.getSecurityInfo(requestId, {
      certificateChain: true,
      rawDER: true,
    });

    if (latestRequestIdForTab.get(tabId) !== requestId) return;

    if (!securityInfo || (securityInfo.state !== "secure" && securityInfo.state !== "weak")) {
      if (tabId === activeTabId) applyIconForActiveTab();
      return;
    }

    const certificates = securityInfo.certificates ?? [];
    const inspected = certificates.map((certificate) =>
      certificate.rawDER ? inspectPublicKey(certificate.rawDER) : UNKNOWN_KEY,
    );
    const chain: ChainCertInfo[] = certificates.map((certificate, index) => ({
      label: labelForChainPosition(index, certificates.length),
      subject: certificate.subject,
      keyAlgorithm: inspected[index].keyAlgorithm,
      isP256: inspected[index].isP256,
    }));

    const chainHasP256 = chain.some((entry) => entry.isP256);
    const leafIsMlkem = inspected[0]?.isMlkem ?? false;
    const leaf = certificates[0];

    const info: CertInfo = {
      state: securityInfo.state,
      isP256: chainHasP256,
      isPqc: !chainHasP256 && leafIsMlkem,
      chain,
      issuer: leaf?.issuer ?? "unknown",
      validFrom: leaf?.validity?.start ?? 0,
      validTo: leaf?.validity?.end ?? 0,
      isEV: securityInfo.isExtendedValidation ?? false,
    };
    originCertInfo.set(origin, info);
    persistCertInfo(origin, info);
    if (tabId === activeTabId) applyIconForActiveTab();
  } catch (error) {
    if (latestRequestIdForTab.get(tabId) !== requestId) return;
    if (tabId === activeTabId) applyIconForActiveTab();
    console.error("CertCheck: failed to inspect certificate for tab", tabId, error);
  }
}

browser.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.tabId >= 0) {
      latestRequestIdForTab.set(details.tabId, details.requestId);
      void checkTabSecurity(details.tabId, details.requestId, details.url);
    }
  },
  { urls: ["<all_urls>"], types: ["main_frame"] },
  ["blocking"],
);

browser.tabs.onRemoved.addListener((tabId) => {
  tabOrigin.delete(tabId);
  latestRequestIdForTab.delete(tabId);
  if (tabId === activeTabId) activeTabId = undefined;
});

browser.tabs.onActivated.addListener(({ tabId }) => {
  activeTabId = tabId;
  applyIconForActiveTab();
});

browser.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.url) {
    const origin = originOf(changeInfo.url);
    if (origin !== undefined) tabOrigin.set(tabId, origin);
    applyIconForActiveTab();
  }
});

void browser.tabs.query({ active: true, currentWindow: true }).then(([tab]) => {
  if (tab?.id !== undefined) {
    activeTabId = tab.id;
    applyIconForActiveTab();
  }
});

browser.runtime.onMessage.addListener((message: unknown) => {
  const request = message as Partial<GetCertInfoMessage>;
  if (request?.type === "get-cert-info" && typeof request.tabId === "number") {
    return (async (): Promise<CertInfoResponse | null> => {
      await cacheLoaded;
      const origin = await resolveTabOrigin(request.tabId as number);
      const info = origin !== undefined ? originCertInfo.get(origin) : undefined;
      return info && origin !== undefined ? { ...info, url: origin } : null;
    })();
  }
  return undefined;
});

// wake up
browser.action.onClicked.addListener(() => { });
browser.windows.onFocusChanged.addListener(() => { });
browser.webNavigation.onBeforeNavigate.addListener(() => { });
browser.webNavigation.onDOMContentLoaded.addListener(() => { });