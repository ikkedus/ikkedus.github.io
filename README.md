# 🔐 CSR & Sleutel Studio — GitHub Pages Certificaat Ondertekeningsverzoek Generator

Een moderne, **100% client-side** webapplicatie om PKCS#10 Certificaat Ondertekeningsverzoeken (CSR's) en Privésleutels te genereren en te downloaden in een **ZIP-archief**, gebouwd met pure HTML, CSS en JavaScript.

![Licentie](https://img.shields.io/badge/licentie-MIT-blue.svg)
![GitHub Pages](https://img.shields.io/badge/implementatie-GitHub%20Pages-success.svg)
![Beveiliging](https://img.shields.io/badge/cryptografie-WebCrypto%20API-brightgreen.svg)

---

## 🌟 Belangrijkste Kenmerken

- **🛡️ 100% Client-Side Privacy**: Alle privésleutels en CSR's worden uitsluitend gegenereerd in het lokale browsergeheugen via de native, hardware-versnelde `crypto.subtle` (Web Crypto API). Er worden nooit privésleutels of domeingegevens naar een externe server verstuurd.
- **🌐 Common Name Validatie (`www.`)**: De Common Name accepteert geldige URL's/domeinnamen en vereist de aanwezigheid van `"www."` (bijv. `www.voorbeeld.nl` of `https://www.voorbeeld.nl`).
- **📦 CSR in ZIP Download**:
  - **CSR in ZIP** (`domein_csr.zip` met `domein.csr` en `info.txt`).
  - **Volledig Pakket ZIP** (`domein.csr`, `domein.key`, `domein.pub`, `info.txt`).
  - **Batch CSR-archief** (verzamelarchief met alleen `.csr` bestanden en `manifest.csv` voor directe indiening bij uw CA).
- **⚡ Twee Generatiemodi**:
  - **Enkele CSR Generator**: Directe invoer met snelle sjablonen, ISO-landselectie en directe voorvertoning.
  - **Bulk / Batch Generator**: Plak een lijst met domeinen of upload `.csv`/`.txt` om tientallen of honderden CSR's en sleutels tegelijk aan te maken met een live voortgangsbalk.
- **🔍 CSR Inspecteur & Decoder**: Plak of sleep een `.csr` bestand om de ASN.1-structuur te controleren, onderwerpvelden te inspecteren en de zelfondertekende handtekening te verifiëren.
- **🔑 Volledige Algoritme-ondersteuning**:
  - **RSA**: 2048-bit, 3072-bit, 4096-bit
  - **ECDSA**: NIST P-256 (`prime256v1`), NIST P-384 (`secp384r1`), NIST P-521
  - **Digest Hashes**: SHA-256, SHA-384, SHA-512

---

## 🚀 Publiceren op GitHub Pages

### Optie 1: Automatisch via GitHub Actions (Aanbevolen)
1. Push deze repository naar GitHub.
2. Ga in uw repository naar **Settings > Pages**.
3. Kies onder **Build and deployment > Source** voor **GitHub Actions**.
4. De workflow in `.github/workflows/deploy.yml` publiceert de site automatisch.

### Optie 2: Direct vanaf een Branch
1. Ga naar **Settings > Pages**.
2. Kies onder **Build and deployment > Source** voor **Deploy from a branch**.
3. Selecteer de `main` (of `master`) branch en de rootfolder `/ (root)`, en klik op **Save**.
4. Uw applicatie is direct live op `https://<gebruikersnaam>.github.io/<repository-naam>/`.

---

## 💻 OpenSSL Verificatiecommando's

U kunt de gegenereerde bestanden eenvoudig verifiëren met standaard OpenSSL CLI-commando's:

### 1. CSR inspecteren en zelfondertekening verifiëren:
```bash
openssl req -text -noout -verify -in www.voorbeeld.nl.csr
```

### 2. Privésleutelstructuur controleren:
```bash
openssl pkey -in www.voorbeeld.nl.key -text -noout
```

### 3. Controleren of de Privésleutel exact bij de CSR hoort:
```bash
openssl req -noout -modulus -in www.voorbeeld.nl.csr | openssl md5
openssl pkey -noout -modulus -in www.voorbeeld.nl.key | openssl md5
```

---

## 📁 Projectstructuur

```
.
├── index.html                  # Hoofdgebruikersinterface (Nederlands)
├── css/
│   └── style.css               # Design system, glassmorphism, responsieve lay-out
├── js/
│   ├── asn1.js                 # ASN.1 DER encoder & decoder
│   ├── crypto-engine.js        # WebCrypto sleutelpaar & PKCS#10 generatie
│   ├── zip-exporter.js         # JSZip verpakking & documentatie (Nederlands)
│   ├── csr-decoder.js          # CSR parser & handtekening validator
│   ├── presets.js              # Sjablonen en Nederlandse landcodes
│   └── app.js                  # Hoofdcontroller & interactieve UI-logica
├── vendor/
│   └── jszip.min.js            # Vendored JSZip 3.10.1 (volledig offline)
├── .github/
│   └── workflows/
│       └── deploy.yml          # GitHub Actions deployment workflow
└── README.md                   # Documentatie & handleiding
```
