import { CertInfoResponse, GetCertInfoMessage } from "./types";

function formatDate(ms: number): string {
  if (!ms) return "unknown";
  return new Date(ms).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function commonName(dn: string): string {
  const match = /(?:^|,)\s*CN=([^,]+)/.exec(dn);
  return match ? match[1] : dn;
}

function hostname(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  options?: { className?: string; text?: string },
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (options?.className) node.className = options.className;
  if (options?.text !== undefined) node.textContent = options.text;
  return node;
}

function renderEmpty(root: HTMLElement): void {
  root.append(
    el("div", {
      className: "empty",
      text: "No certificate information available for this page. It may not use HTTPS, or hasn't finished loading yet.",
    }),
  );
}

function renderBanner(root: HTMLElement, info: CertInfoResponse): void {
  const unsafe = info.isP256 && (info.exchangeAlgorithm.toLowerCase() == "x25519" || info.exchangeAlgorithm.toLowerCase() == "p256");
  const className = unsafe ? "banner-danger" : info.isPqc ? "banner-pqc" : "banner-ok";
  const banner = el("div", { className: `banner ${className}` });
  if (unsafe) {
    banner.append(el("strong", { text: `P-256 key used in the certificate chain with a weaker key exchange algorithm (${info.exchangeAlgorithm}).` }));
    banner.append(document.createTextNode(`Your information may be at risk on this site.`));
  } else if (info.isPqc) {
    banner.append(el("strong", { text: "Post-quantum key." }));
    banner.append(document.createTextNode("This site's certificate uses an ML-KEM key, resistant to future quantum attacks."));
  } else if (info.isP256) {
    banner.textContent = `P-256 was used but with a strong key exchange algorithm (${info.exchangeAlgorithm}).`;
  } else {
    banner.textContent = "No P-256 key detected in this certificate chain.";
  }
  root.append(banner);
}

function renderField(dl: HTMLDListElement, label: string, value: string): void {
  dl.append(el("dt", { text: label }));
  dl.append(el("dd", { text: value }));
}

function renderDetails(root: HTMLElement, info: CertInfoResponse): void {
  root.append(el("div", { className: "site", text: hostname(info.url) }));

  const dl = el("dl");
  renderField(dl, "State", info.state + (info.isEV ? " (EV)" : ""));
  renderField(dl, "Subject", commonName(info.chain[0]?.subject ?? "unknown"));
  renderField(dl, "Issuer", commonName(info.issuer));
  renderField(dl, "Valid from", formatDate(info.validFrom));
  renderField(dl, "Valid to", formatDate(info.validTo));
  root.append(dl);
}

function renderChain(root: HTMLElement, info: CertInfoResponse): void {
  root.append(el("div", { className: "chain-heading", text: "Certificate chain" }));

  const list = el("ul", { className: "chain" });
  for (const entry of info.chain) {
    const item = el("li", { className: entry.isP256 ? "danger" : "" });
    item.append(el("span", { className: "chain-label", text: entry.label }));
    item.append(el("span", { className: "chain-alg", text: entry.keyAlgorithm }));
    list.append(item);
  }
  root.append(list);
}

function render(info: CertInfoResponse | null): void {
  const root = document.getElementById("root");
  if (!root) return;
  root.replaceChildren();

  if (!info) {
    renderEmpty(root);
    return;
  }
  renderBanner(root, info);
  renderDetails(root, info);
  renderChain(root, info);
}

async function main(): Promise<void> {
  const message: GetCertInfoMessage = { type: "get-cert-info" };
  const info = (await browser.runtime.sendMessage(message)) as CertInfoResponse | null;
  render(info);
}

void main();
