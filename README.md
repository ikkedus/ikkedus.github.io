# 🔐 CSR & Key Studio — GitHub Pages Certificate Signing Request Generator

A modern, high-security, **100% client-side** web application to generate PKCS#10 Certificate Signing Requests (CSRs) and Private Keys packaged into a **ZIP archive** using pure HTML, CSS, and JavaScript.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![GitHub Pages](https://img.shields.io/badge/deployment-GitHub%20Pages-success.svg)
![Security](https://img.shields.io/badge/cryptography-WebCrypto%20API-brightgreen.svg)

---

## 🌟 Key Features

- **🛡️ 100% Client-Side Privacy**: All private keys and CSRs are generated in your local browser sandbox via native hardware-accelerated `crypto.subtle` (Web Crypto API). No private keys or domains ever touch any server.
- **📦 ZIP Archiving**: Download all generated files in a clean `.zip` file containing:
  - `<domain>.csr` (Certificate Signing Request PEM)
  - `<domain>.key` (Private Key in PKCS#8 PEM format)
  - `<domain>.pub` (Public Key PEM)
  - `info.txt` (Complete metadata + OpenSSL verification instructions)
- **⚡ Dual Generation Modes**:
  - **Single CSR Generator**: Rich form with preset templates, dynamic SAN chips, ISO country lookup, and live preview.
  - **Bulk / Batch Generator**: Paste a list of domains or upload `.csv`/`.txt` to generate tens or hundreds of distinct CSRs/keys with a live progress bar and download all in a structured ZIP.
- **🔍 CSR Inspector & Decoder**: Paste or drop any `.csr` file to parse the ASN.1 structure, extract Subject RDNs, SANs, Public Key details, and verify digital self-signatures directly in-browser.
- **🔑 Full Algorithm Support**:
  - **RSA**: 2048-bit, 3072-bit, 4096-bit
  - **ECDSA**: NIST P-256 (`prime256v1`), NIST P-384 (`secp384r1`), NIST P-521
  - **Digest Hashes**: SHA-256, SHA-384, SHA-512
- **🏷️ Subject Alternative Names (SAN)**: Dynamic DNS names, IP addresses, emails, and URIs (RFC 5280).
- **🎨 Ultra-Premium UI**: Sleek dark cybersecurity theme, glassmorphic cards, luminous glowing accents, responsive layout, and copy buttons.

---

## 🚀 GitHub Pages Deployment

### Option 1: Automatic GitHub Actions (Recommended)
1. Push this repository to GitHub.
2. Go to **Settings > Pages**.
3. Under **Build and deployment > Source**, select **GitHub Actions**.
4. The workflow in `.github/workflows/deploy.yml` will automatically build and publish your site.

### Option 2: Direct Branch Deployment
1. Go to **Settings > Pages**.
2. Under **Build and deployment > Source**, choose **Deploy from a branch**.
3. Select `main` (or `master`) and `/ (root)` folder, then click **Save**.
4. Your site will be live at `https://<username>.github.io/<repository-name>/`.

---

## 💻 OpenSSL Verification Commands

You can verify the generated files using standard OpenSSL CLI commands:

### 1. Verify CSR and view all attributes:
```bash
openssl req -text -noout -verify -in example.com.csr
```

### 2. Verify Private Key structure:
```bash
openssl pkey -in example.com.key -text -noout
```

### 3. Verify that Private Key matches CSR (hashes must match):
```bash
openssl req -noout -modulus -in example.com.csr | openssl md5
openssl pkey -noout -modulus -in example.com.key | openssl md5
```

---

## 📁 Project Structure

```
.
├── index.html                  # Main application single-page interface
├── css/
│   └── style.css               # Design system, glassmorphism, responsive layout, animations
├── js/
│   ├── asn1.js                 # ASN.1 DER encoder & decoder primitives
│   ├── crypto-engine.js        # Web Crypto key generation, PKCS#10 CSR construction & signing
│   ├── zip-exporter.js         # JSZip bundling, file formatting, metadata generator
│   ├── csr-decoder.js          # CSR parser and validator for the inspector tool
│   ├── presets.js              # Country codes list, pre-configured cert templates
│   └── app.js                  # UI controllers, event listeners, batch processing & tabs
├── vendor/
│   └── jszip.min.js            # Vendored JSZip 3.10.1 (offline & standalone)
├── .github/
│   └── workflows/
│       └── deploy.yml          # GitHub Pages automated deployment workflow
└── README.md                   # Documentation & guide
```

---

## 🔒 Security Guarantee

- **Air-Gapped Operation**: Once the static files are loaded, you can disconnect your Internet connection and generate CSRs completely offline.
- **Zero Third-Party Trackers**: No external tracking scripts, CDNs, or telemetry are used. All libraries are vendored locally.
- **Standard-Compliant**: Complies strictly with RFC 2986 (PKCS#10), RFC 5280 (X.509), and RFC 5208 (PKCS#8).
