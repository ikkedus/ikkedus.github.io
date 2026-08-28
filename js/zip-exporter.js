/**
 * ZIP Export Hulpprogramma met JSZip (Nederlands).
 * Genereert gestructureerde ZIP-archieven voor enkele en batch CSR/Sleutel generatie.
 */

(function (global) {
  'use strict';

  function getJSZip() {
    if (typeof window !== 'undefined' && window.JSZip) return window.JSZip;
    if (typeof globalThis !== 'undefined' && globalThis.JSZip) return globalThis.JSZip;
    if (typeof global !== 'undefined' && global.JSZip) return global.JSZip;
    if (typeof module !== 'undefined' && module.exports && typeof module.exports === 'function') return module.exports;
    return undefined;
  }

  class ZipExporter {
    constructor() {
      const jszip = getJSZip();
      if (!jszip) {
        throw new Error('JSZip-bibliotheek is vereist voor ZIP-verpakking.');
      }
      this.JSZip = jszip;
    }

    /**
     * Schoon domeinnaam op voor veilige bestandsnamen
     */
    sanitizeFilename(name) {
      if (!name) return 'certificaat';
      return name
        .replace(/^\*\./, 'wildcard_')
        .replace(/[^a-zA-Z0-9_\-\.]/g, '_')
        .toLowerCase();
    }

    /**
     * Genereer documentatie- en verificatietekst voor certificaataanvraag
     */
    generateInfoText(item) {
      const meta = item.metadata || {};
      const cn = meta.commonName || 'Naamloos';
      const safeName = this.sanitizeFilename(cn);

      return `================================================================================
CERTIFICAAT ONDERTEKENINGSVERZOEK (CSR) & PRIVÉSLEUTEL ARCHIEF
================================================================================
Aangemaakt op:    ${meta.createdAt || new Date().toISOString()}
Common Name (CN): ${cn}
Organisatie (O):  ${meta.organization || 'N.v.t.'}
Land (C):         ${meta.country || 'N.v.t.'}
Sleutelalgoritme: ${meta.keyDetails || meta.keyType || 'RSA 2048-bit'}
Hash-algoritme:   ${meta.hashAlgorithm || 'SHA-256'}

BEVEILIGINGSINSTRUCTIE:
--------------------------------------------------------------------------------
- Bewaar uw Privésleutel (${safeName}.key) STRIKT GEHEIM en VEILIG.
- Deel uw privésleutel nooit via e-mail of met onbevoegden.
- Stuur uitsluitend het CSR-bestand (${safeName}.csr) naar uw Certificaatautoriteit (CA).

MEEGELEVERDE BESTANDEN:
--------------------------------------------------------------------------------
- ${safeName}.csr          : Certificaat Ondertekeningsverzoek (Verzend naar uw CA / Let's Encrypt / DigiCert)
- ${safeName}.key          : Privésleutel in standaard PKCS#8 PEM-formaat
- ${safeName}.pub          : Publieke sleutel in PEM-formaat
- info.txt                 : Deze documentatie en verificatiehandleiding

OPENSSL VERIFICATIECOMMANDO'S:
--------------------------------------------------------------------------------
1. Inspecteer en verifieer de CSR-zelfondertekening:
   $ openssl req -text -noout -verify -in ${safeName}.csr

2. Controleer de integriteit van de privésleutel:
   $ openssl pkey -in ${safeName}.key -text -noout

3. Controleer of de CSR en Privésleutel bij elkaar horen (modulus hash):
   $ openssl req -noout -modulus -in ${safeName}.csr | openssl md5
   $ openssl pkey -noout -modulus -in ${safeName}.key | openssl md5

100% client-side gegenereerd via de browser Web Crypto API.
================================================================================
`;
    }

    /**
     * Verpak een enkele CSR + Sleutel in een ZIP-archief
     */
    async createSingleZip(item, options = {}) {
      const zip = new this.JSZip();
      const cn = item.metadata?.commonName || 'domein';
      const safeName = this.sanitizeFilename(cn);

      // CSR-bestand
      zip.file(`${safeName}.csr`, item.csrPem);

      // Privésleutel (PKCS#8)
      zip.file(`${safeName}.key`, item.privateKeyPem);

      // Optionele traditionele PKCS#1 RSA sleutel
      if (item.rsaPrivateKeyPem && options.includeRsaPkcs1) {
        zip.file(`${safeName}_rsa_pkcs1.key`, item.rsaPrivateKeyPem);
      }

      // Publieke sleutel
      if (item.publicKeyPem) {
        zip.file(`${safeName}.pub`, item.publicKeyPem);
      }

      // Info tekst
      zip.file(`info.txt`, this.generateInfoText(item));

      const content = await zip.generateAsync({
        type: 'blob',
        compression: 'DEFLATE',
        compressionOptions: { level: 6 }
      });

      const zipFilename = options.filename || `${safeName}_pakket.zip`;
      return { blob: content, filename: zipFilename };
    }

    /**
     * Verpak alleen het CSR-bestand in een ZIP-archief
     */
    async createCsrOnlyZip(item, options = {}) {
      const zip = new this.JSZip();
      const cn = item.metadata?.commonName || 'domein';
      const safeName = this.sanitizeFilename(cn);

      // CSR-bestand
      zip.file(`${safeName}.csr`, item.csrPem);

      // Publieke sleutel
      if (item.publicKeyPem && options.includePub) {
        zip.file(`${safeName}.pub`, item.publicKeyPem);
      }

      // Documentatie
      if (options.includeInfo !== false) {
        zip.file(`info.txt`, this.generateInfoText(item));
      }

      const content = await zip.generateAsync({
        type: 'blob',
        compression: 'DEFLATE',
        compressionOptions: { level: 6 }
      });

      const zipFilename = options.filename || `${safeName}_csr.zip`;
      return { blob: content, filename: zipFilename };
    }

    /**
     * Verpak meerdere CSR's + Sleutels in een gecombineerd batch ZIP-archief
     */
    async createBatchZip(items, options = {}) {
      const zip = new this.JSZip();
      const structure = options.structure || 'folders'; // 'folders' | 'flat'

      const manifestRows = [
        ['Common Name (CN)', 'Sleutelalgoritme', 'Hash', 'Aangemaakt op', 'CSR Bestandsnaam', 'Sleutel Bestandsnaam']
      ];

      const summaryList = [];

      items.forEach((item, index) => {
        const cn = item.metadata?.commonName || `certificaat_${index + 1}`;
        const safeName = this.sanitizeFilename(cn);

        let csrPath, keyPath;

        if (structure === 'folders') {
          const folder = zip.folder(safeName);
          folder.file(`${safeName}.csr`, item.csrPem);
          folder.file(`${safeName}.key`, item.privateKeyPem);
          if (item.publicKeyPem) folder.file(`${safeName}.pub`, item.publicKeyPem);
          folder.file(`info.txt`, this.generateInfoText(item));

          csrPath = `${safeName}/${safeName}.csr`;
          keyPath = `${safeName}/${safeName}.key`;
        } else {
          zip.file(`${safeName}.csr`, item.csrPem);
          zip.file(`${safeName}.key`, item.privateKeyPem);
          if (item.publicKeyPem) zip.file(`${safeName}.pub`, item.publicKeyPem);

          csrPath = `${safeName}.csr`;
          keyPath = `${safeName}.key`;
        }

        manifestRows.push([
          `"${cn.replace(/"/g, '""')}"`,
          `"${item.metadata?.keyDetails || item.metadata?.keyType || ''}"`,
          `"${item.metadata?.hashAlgorithm || ''}"`,
          `"${item.metadata?.createdAt || ''}"`,
          `"${csrPath}"`,
          `"${keyPath}"`
        ]);

        summaryList.push(item.metadata);
      });

      // Voeg Manifest CSV toe
      const csvContent = manifestRows.map(r => r.join(',')).join('\r\n');
      zip.file('manifest.csv', csvContent);

      // Voeg Samenvatting JSON toe
      zip.file('summary.json', JSON.stringify(summaryList, null, 2));

      // Voeg Master README toe
      const masterReadme = `================================================================================
BATCH CERTIFICAAT ONDERTEKENINGSVERZOEK (CSR) & PRIVÉSLEUTEL ARCHIEF
================================================================================
Totaal aantal certificaten: ${items.length}
Aangemaakt op:              ${new Date().toISOString()}
Archiefstructuur:           ${structure === 'folders' ? 'Submappen per domein' : 'Platte lijst'}

INVENTARIS:
--------------------------------------------------------------------------------
${items.map((it, idx) => `${(idx + 1).toString().padStart(3, ' ')}. ${it.metadata?.commonName || 'Naamloos'} (${it.metadata?.keyDetails || 'RSA'})`).join('\n')}

OVERZICHT BESTANDEN:
--------------------------------------------------------------------------------
- manifest.csv : Overzichtstabel van alle certificaten en algoritmes
- summary.json : Gestructureerde JSON metadata export
- *.csr        : Verzend deze verzoeken naar uw Certificaatautoriteit (CA)
- *.key        : Bewaar deze privésleutels STRIKT GEHEIM en deel ze nooit

100% client-side gegenereerd via de browser Web Crypto API.
================================================================================
`;
      zip.file('README.txt', masterReadme);

      const content = await zip.generateAsync({
        type: 'blob',
        compression: 'DEFLATE',
        compressionOptions: { level: 6 }
      });

      const dateStr = new Date().toISOString().slice(0, 10).replace(/-/g, '');
      const zipFilename = options.filename || `batch_csrs_${dateStr}_${items.length}_items.zip`;

      return { blob: content, filename: zipFilename };
    }

    /**
     * Verpak alleen CSR's in een gecombineerd batch ZIP-archief (zonder privésleutels)
     */
    async createBatchCsrOnlyZip(items, options = {}) {
      const zip = new this.JSZip();
      const structure = options.structure || 'flat';

      const manifestRows = [
        ['Common Name (CN)', 'Sleutelalgoritme', 'Hash', 'Aangemaakt op', 'CSR Bestandsnaam']
      ];

      items.forEach((item, index) => {
        const cn = item.metadata?.commonName || `certificaat_${index + 1}`;
        const safeName = this.sanitizeFilename(cn);

        let csrPath;
        if (structure === 'folders') {
          const folder = zip.folder(safeName);
          folder.file(`${safeName}.csr`, item.csrPem);
          folder.file(`info.txt`, this.generateInfoText(item));
          csrPath = `${safeName}/${safeName}.csr`;
        } else {
          zip.file(`${safeName}.csr`, item.csrPem);
          csrPath = `${safeName}.csr`;
        }

        manifestRows.push([
          `"${cn.replace(/"/g, '""')}"`,
          `"${item.metadata?.keyDetails || item.metadata?.keyType || ''}"`,
          `"${item.metadata?.hashAlgorithm || ''}"`,
          `"${item.metadata?.createdAt || ''}"`,
          `"${csrPath}"`
        ]);
      });

      const csvContent = manifestRows.map(r => r.join(',')).join('\r\n');
      zip.file('csr_manifest.csv', csvContent);

      const content = await zip.generateAsync({
        type: 'blob',
        compression: 'DEFLATE',
        compressionOptions: { level: 6 }
      });

      const dateStr = new Date().toISOString().slice(0, 10).replace(/-/g, '');
      const zipFilename = options.filename || `batch_csrs_alleen_${dateStr}_${items.length}_items.zip`;

      return { blob: content, filename: zipFilename };
    }

    /**
     * Trigger browser bestandsdownload vanaf Blob of String
     */
    downloadBlob(blobOrString, filename, mimeType = 'application/octet-stream') {
      const blob = blobOrString instanceof Blob ? blobOrString : new Blob([blobOrString], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      setTimeout(() => {
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      }, 200);
    }
  }

  global.ZipExporter = ZipExporter;

})(typeof window !== 'undefined' ? window : globalThis);
