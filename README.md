# CertCheck

A Firefox extension that checks if the sites you visit may be vulnerable to attacks on ECC P-256. If so, it shows a warning icon.

Only shows a warning if the site uses an ECC P-256 cert somewhere in the chain **and** a weaker key exchange algorithm: X25519 or P-256.

<a href="https://addons.mozilla.org/en-US/firefox/addon/certchecker/"><img src="./img/get.png" alt="Firefox addons logo"></a>

## Example:

<img src="./img/screenshot.png" alt="screenshot showing Hacker News using a p-256 cert" width="500" />

## Why make this?

Although we don't know everything yet, recent news points to an issue with ECC P-256. See [schneier](https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html), [google](https://blog.google/security/keeping-https-connections-safe-in-chrome/).

If data sent to such sites may be compromised, now or in the future (see [Harvest now, decrypt later](https://en.wikipedia.org/wiki/Harvest_now,_decrypt_later)), then I want to know before using & sending my data to such sites.

## Icons
* default (grey)
* ECC P-256 detected w/ weak exchange algo (grey with red slash)
* Using MLKEM cert, and no P-256 in the cert chain (green)

## Can't you already see this in Firefox

Yes, but it's 4-5 clicks away and I want to see it on the toolbar.

## How it works

Uses `browser.webRequest.getSecurityInfo` which is only available in Firefox AFAIK.

https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/webRequest/getSecurityInfo

## Data use, Privacy Policy

No data use, runs locally.

## Build

Requires [pnpm](https://pnpm.io).

```sh
nvm use; 
nvm install;
pnpm install;
pnpm run build;
```

## Try in Firefox

1. `pnpm run build`
2. Open `about:debugging` -> "This Firefox" -> "Load Temporary Add-on"
3. Select `dist/manifest.json`

## Permissions

- `webRequest` / `webRequestBlocking` to read certificate info via `getSecurityInfo()`.
- `host_permissions: <all_urls>` to do so for every site.
- `storage` to cache cert info in the browser session.

## Disclaimer

I'm not a cryptographer and information about this situation is scarce. It's not certain to what extent ECC P-256 is compromised (if at all).