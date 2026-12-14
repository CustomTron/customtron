# Security Policy

CustomTron generates TRON vanity addresses with a split-key protocol: your Generation Private Key is created in your browser, our servers only ever receive the matching public key, and the final wallet key is assembled on your side. This file explains how to report a vulnerability and how to check the code yourself.

Full description of what is checked and what is not: **https://customtron.com/customtron-security.html**

## Reporting a vulnerability

- Email: **custom.tron@proton.me**
- Telegram: **[@customtronbot](https://t.me/customtronbot)**
- Machine-readable contact: https://customtron.com/.well-known/security.txt

Please include a description of the issue, the steps to reproduce it and the affected URL or file. Do not access other customers' orders or data while testing, and do not run load or denial-of-service tests against the live site. Please give us reasonable time to fix an issue before disclosing it publicly.

## What is in scope

- The files in this repository: `crypto.js`, `vanity-worker.js`, `noble-bundle.js`, `combine.js`
- The key-handling pages on customtron.com (order page, free generator) and the code-integrity check on the order page
- Anything that would let someone other than the customer learn or reconstruct a customer's private key

## Verify it yourself

### 1. The files on the site match this repository

The order page does this automatically on every load (badge *Code verified*). To check by hand:

```
curl -s https://customtron.com/crypto.js        | sha256sum
curl -s https://customtron.com/vanity-worker.js | sha256sum
curl -s https://customtron.com/noble-bundle.js  | sha256sum
```

On macOS use `shasum -a 256`. Each hash must match the line for that file in [`CHECKSUMS.txt`](CHECKSUMS.txt).

### 2. The files in this repository match `CHECKSUMS.txt`

```
git clone https://github.com/customtron/customtron.git
cd customtron
sha256sum crypto.js vanity-worker.js noble-bundle.js combine.js
```

### 3. Combine your key offline

`combine.js` has no dependencies and makes no network calls. Run it on a machine that is disconnected from the internet; it asks for your Generation Private Key in a hidden prompt and prints `MATCH` only if the recovered key controls your vanity address. See the README for the exact command, and run the tests with:

```
node test/combine.test.js
```

## What the in-page check does not cover

The order page checks the three key-handling files against `CHECKSUMS.txt` and blocks key generation if any of them differs. It does not cover the HTML page itself: your Generation Private Key is created by the page our server sends you at that moment. If you plan to hold significant funds, verify the hashes yourself before you start and combine the key offline.

## Supported versions

Only the current version of the site and the latest release in this repository are supported. Changes are listed in [`CHANGELOG.md`](CHANGELOG.md).
