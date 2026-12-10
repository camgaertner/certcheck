import { ExpiringCache } from "./cache";
import { UNSECURE_ICON, PQC_ICON, SECURE_ICON } from "./icon";
import { CertInfo, ChainCertInfo, GetCertInfoMessage, CertInfoResponse, Tlv, KeyInspection, StoredCertInfo } from "./types";

const OID_RSA_ENCRYPTION = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC_PUBLIC_KEY = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ED25519 = [0x2b, 0x65, 0x70];
const OID_PRIME256V1 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_SECP384R1 = [0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_SECP521R1 = [0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_ML_KEM_512 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01];
const OID_ML_KEM_768 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
const OID_ML_KEM_1024 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];

const UNKNOWN_KEY: KeyInspection = { keyAlgorithm: "unknown", isP256: false, isMlkem: false };

const MAX_CACHE_ENTRIES = 1024;
const CACHE_TTL_MS = 3 * 24 * 60 * 60 * 1000;
const CACHE_KEY_PREFIX = "cert:";

const originCertInfo = new ExpiringCache<CertInfo>(MAX_CACHE_ENTRIES);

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

function GetOrigin(url: string | undefined): string | undefined {
  if (!url) {
    return undefined;
  }
  try {
    return new URL(url).origin;
  } catch {
    return undefined;
  }
}

async function collectSecurityInfo(tabId: number, requestId: string, url: string): Promise<void> {
  const origin = GetOrigin(url);
  if (origin === undefined) return;
  await originCertInfoCacheLoaded;

  // Exists
  if (originCertInfo.get(origin)) {
    return;
  }

  try {
    const securityInfo = await browser.webRequest.getSecurityInfo(requestId, {
      certificateChain: true,
      rawDER: true,
    });

    if (!securityInfo || (securityInfo.state !== "secure" && securityInfo.state !== "weak")) {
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
      exchangeAlgorithm: securityInfo.keaGroupName ?? ""
    };

    // Save
    const expiresAt = Date.now() + CACHE_TTL_MS;
    const evictedOrigin = originCertInfo.set(origin, info, expiresAt);
    const stored: StoredCertInfo = { info, expiresAt };
    void browser.storage.local.set({ [CACHE_KEY_PREFIX + origin]: stored });
    if (evictedOrigin !== undefined) {
      void browser.storage.local.remove(CACHE_KEY_PREFIX + evictedOrigin);
    }
  } catch (error) {
    console.error("CertCheck: failed to inspect certificate for tab", tabId, error);
  }
}

async function updateCurrentTabOrigin(url: string | undefined) {
  if (!url) {
    const [tab] = await browser.tabs.query({ active: true, lastFocusedWindow: true });
    url = tab?.url;
  }
  if (!url) {
    return;
  }

  const origin = GetOrigin(url);
  if (!origin) {
    return;
  }
  void browser.storage.session.set({ "currentOrigin": origin });

  // Update icon
  originCertInfoCacheLoaded.then(() => {
    const info = originCertInfo.get(origin);
    applyIcon(info)
  });
}

async function GetCurrentTabInfo() {
  const { currentOrigin } = await browser.storage.session.get('currentOrigin');
  if (typeof currentOrigin !== "string") {
    return undefined;
  }
  await originCertInfoCacheLoaded;
  const info = originCertInfo.get(currentOrigin);
  if (info) {
    applyIcon(info)
    return { ...info, url: currentOrigin }
  }
}

async function applyIcon(info: CertInfo | undefined): Promise<void> {
  let path = SECURE_ICON;
  let title = "CertCheck: secure";
  const unsafe = info && info.isP256 && (info.exchangeAlgorithm.toLowerCase() == "x25519" || info.exchangeAlgorithm.toLowerCase() == "p256");

  if (unsafe) {
    path = UNSECURE_ICON;
    title = "CertCheck: P-256 certificate detected";
  } else if (info?.isPqc) {
    path = PQC_ICON;
    title = "CertCheck: post-quantum (ML-KEM) key exchange";
  }

  await browser.action.setIcon({ path });
  await browser.action.setTitle({ title });
}

// Cache
const originCertInfoCacheLoaded = browser.storage.local.get(null).then((stored) => {
  const now = Date.now();
  const removedKeys: string[] = [];

  for (const [key, value] of Object.entries(stored)) {
    if (!key.startsWith(CACHE_KEY_PREFIX)) continue;
    const { info, expiresAt } = value as StoredCertInfo;
    if (expiresAt <= now) {
      removedKeys.push(key);
      continue;
    }
    const origin = key.slice(CACHE_KEY_PREFIX.length);
    const evictedOrigin = originCertInfo.set(origin, info, expiresAt);
    if (evictedOrigin !== undefined) {
      removedKeys.push(CACHE_KEY_PREFIX + evictedOrigin)
    }
  }

  if (removedKeys.length > 0) void browser.storage.local.remove(removedKeys);
});

{ // Listeners
  browser.webRequest.onHeadersReceived.addListener(
    (details) => {
      if (details.tabId >= 0) {
        void collectSecurityInfo(details.tabId, details.requestId, details.url);
      }
    },
    { urls: ["<all_urls>"], types: ["main_frame", "xmlhttprequest", "media", "image", "stylesheet"] },
    ["blocking"],
  );

  browser.tabs.onActivated.addListener((_info) => {
    updateCurrentTabOrigin(undefined);
  });

  browser.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
    if (changeInfo.url && tab.active) {
      updateCurrentTabOrigin(changeInfo.url);
    }
  });

  browser.windows.onFocusChanged.addListener(() => {
    updateCurrentTabOrigin(undefined);
  });

  void browser.tabs.query({ active: true, currentWindow: true }).then(([tab]) => {
    if (tab?.url) {
      updateCurrentTabOrigin(tab.url);
    }
  });

  browser.runtime.onMessage.addListener((message: unknown) => {
    const request = message as Partial<GetCertInfoMessage>;
    if (request?.type === "get-cert-info") {
      return (async (): Promise<CertInfoResponse | null> => {
        await originCertInfoCacheLoaded;
        const info = await GetCurrentTabInfo();
        return info || null;
      })();
    }
    return undefined;
  });

  browser.action.onClicked.addListener(() => { });
}