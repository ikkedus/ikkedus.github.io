/**
 * ZIP Exporter Utility using JSZip.
 * Generates structured ZIP archives for single and batch CSR/Key generation.
 */

(function (global) {
  'use strict';

  class ZipExporter {
    constructor() {
      if (typeof global.JSZip === 'undefined') {
        throw new Error('JSZip library is required for ZIP packaging.');
      }
    }

    /**
     * Clean domain name for safe filenames
     */
    sanitizeFilename(name) {
      if (!name) return 'certificate';
      return name
        .replace(/^\*\./, 'wildcard_')
        .replace(/[^a-zA-Z0-9_\-\.]/g, '_')
        .toLowerCase();
    }

    /**
     * Generate human-readable info README text for a certificate request
     */
    generateInfoText(item) {
      const meta = item.metadata || {};
      const cn = meta.commonName || 'Unnamed';
      const safeName = this.sanitizeFilename(cn);
      const sans = (meta.sans || []).map(s => typeof s === 'string' ? s : `${s.type}:${s.value}`).join(', ');

      return `================================================================================
CERTIFICATE SIGNING REQUEST (CSR) & PRIVATE KEY ARCHIVE
================================================================================
Generated: ${meta.createdAt || new Date().toISOString()}
Common Name (CN): ${cn}
Organization (O): ${meta.organization || 'N/A'}
Country (C):      ${meta.country || 'N/A'}
Key Algorithm:    ${meta.keyDetails || meta.keyType || 'RSA 2048-bit'}
Hash Algorithm:   ${meta.hashAlgorithm || 'SHA-256'}
Subject Alt Names: ${sans || 'None'}

SECURITY NOTICE:
--------------------------------------------------------------------------------
- Keep your Private Key (${safeName}.key) SECURE and CONFIDENTIAL.
- Never email your private key or share it with unauthorized parties.
- Only send the CSR file (${safeName}.csr) to your Certificate Authority (CA).

INCLUDED FILES:
--------------------------------------------------------------------------------
- ${safeName}.csr          : Certificate Signing Request (Send to CA / Let's Encrypt / DigiCert)
- ${safeName}.key          : Private Key in standard PKCS#8 PEM format
- ${safeName}.pub          : Subject Public Key in PEM format
- info.txt                 : This documentation and verification summary

VERIFICATION COMMANDS (OpenSSL):
--------------------------------------------------------------------------------
1. Inspect & verify CSR self-signature:
   $ openssl req -text -noout -verify -in ${safeName}.csr

2. Verify Private Key integrity:
   $ openssl pkey -in ${safeName}.key -text -noout

3. Verify CSR and Private Key match (modulus / public key hash):
   $ openssl req -noout -modulus -in ${safeName}.csr | openssl md5
   $ openssl pkey -noout -modulus -in ${safeName}.key | openssl md5

Generated with 100% client-side privacy via Web Crypto API.
================================================================================
`;
    }

    /**
     * Package a single CSR + Key pair into a ZIP archive
     */
    async createSingleZip(item, options = {}) {
      const zip = new global.JSZip();
      const cn = item.metadata?.commonName || 'domain';
      const safeName = this.sanitizeFilename(cn);

      // CSR file
      zip.file(`${safeName}.csr`, item.csrPem);

      // Private Key (PKCS#8)
      zip.file(`${safeName}.key`, item.privateKeyPem);

      // Optional PKCS#1 traditional RSA Key
      if (item.rsaPrivateKeyPem && options.includeRsaPkcs1) {
        zip.file(`${safeName}_rsa_pkcs1.key`, item.rsaPrivateKeyPem);
      }

      // Public Key
      if (item.publicKeyPem) {
        zip.file(`${safeName}.pub`, item.publicKeyPem);
      }

      // Info text
      zip.file(`info.txt`, this.generateInfoText(item));

      const content = await zip.generateAsync({
        type: 'blob',
        compression: 'DEFLATE',
        compressionOptions: { level: 6 }
      });

      const zipFilename = options.filename || `${safeName}_csr_package.zip`;
      return { blob: content, filename: zipFilename };
    }

    /**
     * Package only the CSR into a ZIP archive
     */
    async createCsrOnlyZip(item, options = {}) {
      const zip = new global.JSZip();
      const cn = item.metadata?.commonName || 'domain';
      const safeName = this.sanitizeFilename(cn);

      // CSR file
      zip.file(`${safeName}.csr`, item.csrPem);

      // Public Key
      if (item.publicKeyPem && options.includePub) {
        zip.file(`${safeName}.pub`, item.publicKeyPem);
      }

      // Documentation info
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
     * Package multiple CSRs + Keys into a unified batch ZIP archive
     */
    async createBatchZip(items, options = {}) {
      const zip = new global.JSZip();
      const structure = options.structure || 'folders'; // 'folders' | 'flat'

      const manifestRows = [
        ['Common Name (CN)', 'Key Algorithm', 'Hash', 'SANs', 'Created At', 'CSR Filename', 'Key Filename']
      ];

      const summaryList = [];

      items.forEach((item, index) => {
        const cn = item.metadata?.commonName || `certificate_${index + 1}`;
        const safeName = this.sanitizeFilename(cn);
        const sans = (item.metadata?.sans || []).map(s => typeof s === 'string' ? s : `${s.type}:${s.value}`).join('; ');

        let csrPath, keyPath, infoPath;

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
          `"${sans.replace(/"/g, '""')}"`,
          `"${item.metadata?.createdAt || ''}"`,
          `"${csrPath}"`,
          `"${keyPath}"`
        ]);

        summaryList.push(item.metadata);
      });

      // Add Master Manifest CSV
      const csvContent = manifestRows.map(r => r.join(',')).join('\r\n');
      zip.file('manifest.csv', csvContent);

      // Add Master Summary JSON
      zip.file('summary.json', JSON.stringify(summaryList, null, 2));

      // Add Master README
      const masterReadme = `================================================================================
BATCH CERTIFICATE SIGNING REQUEST (CSR) & PRIVATE KEY REPOSITORY
================================================================================
Total Certificates: ${items.length}
Generated At:       ${new Date().toISOString()}
Archive Structure:  ${structure === 'folders' ? 'Subfolders per domain' : 'Flat directory'}

INVENTORY:
--------------------------------------------------------------------------------
${items.map((it, idx) => `${(idx + 1).toString().padStart(3, ' ')}. ${it.metadata?.commonName || 'Unnamed'} (${it.metadata?.keyDetails || 'RSA'})`).join('\n')}

FILES OVERVIEW:
--------------------------------------------------------------------------------
- manifest.csv : Spreadsheet of all certificates, algorithms, and SANs
- summary.json : Structured JSON metadata export
- *.csr        : Submit these requests to your Certificate Authority (CA)
- *.key        : Keep these private keys SECURE and NEVER disclose them

Generated with 100% client-side privacy via Web Crypto API.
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
     * Package only CSRs into a unified batch ZIP archive (without private keys)
     */
    async createBatchCsrOnlyZip(items, options = {}) {
      const zip = new global.JSZip();
      const structure = options.structure || 'flat';

      const manifestRows = [
        ['Common Name (CN)', 'Key Algorithm', 'Hash', 'SANs', 'Created At', 'CSR Filename']
      ];

      items.forEach((item, index) => {
        const cn = item.metadata?.commonName || `certificate_${index + 1}`;
        const safeName = this.sanitizeFilename(cn);
        const sans = (item.metadata?.sans || []).map(s => typeof s === 'string' ? s : `${s.type}:${s.value}`).join('; ');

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
          `"${sans.replace(/"/g, '""')}"`,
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
      const zipFilename = options.filename || `batch_csrs_only_${dateStr}_${items.length}_items.zip`;

      return { blob: content, filename: zipFilename };
    }

    /**
     * Trigger browser file download from Blob or String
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
