/**
 * Hoofdapplicatie Controller voor CSR & Privésleutel Studio (Nederlands).
 */

document.addEventListener('DOMContentLoaded', () => {
  'use strict';

  // Componenten initialiseren
  const cryptoEngine = new window.CryptoEngine();
  const csrDecoder = new window.CSRDecoder();
  const zipExporter = new window.ZipExporter();
  const presets = window.CSR_PRESETS;

  // Status
  const state = {
    currentTab: 'single',
    single: {
      lastResult: null
    },
    batch: {
      items: [],
      results: [],
      isProcessing: false
    }
  };

  // DOM Elementen
  const tabs = document.querySelectorAll('.nav-tab');
  const tabPanes = document.querySelectorAll('.tab-pane');
  const toastContainer = document.getElementById('toast-container');

  // Landkeuzelijst vullen
  function populateCountryDropdowns() {
    const countrySelects = document.querySelectorAll('select[name="country"]');
    countrySelects.forEach(select => {
      select.innerHTML = '<option value="">Selecteer Land (Optioneel)</option>';
      presets.COUNTRIES.forEach(c => {
        const opt = document.createElement('option');
        opt.value = c.code;
        opt.textContent = `${c.code} - ${c.name}`;
        select.appendChild(opt);
      });
    });
  }

  // Toast Notificatiesysteem
  function showToast(message, type = 'info', duration = 3500) {
    const toast = document.createElement('div');
    toast.className = `toast toast-${type} animate-slide-in`;

    const icon = type === 'success' ? '✓' : (type === 'error' ? '✕' : 'ℹ');
    toast.innerHTML = `
      <span class="toast-icon">${icon}</span>
      <span class="toast-message">${message}</span>
      <button class="toast-close" aria-label="Sluiten">&times;</button>
    `;

    toast.querySelector('.toast-close').addEventListener('click', () => {
      toast.classList.add('animate-fade-out');
      setTimeout(() => toast.remove(), 250);
    });

    toastContainer.appendChild(toast);

    setTimeout(() => {
      if (toast.parentNode) {
        toast.classList.add('animate-fade-out');
        setTimeout(() => toast.remove(), 250);
      }
    }, duration);
  }

  // Kopiëren naar klembord
  async function copyToClipboard(text, successMsg = 'Gekopieerd naar klembord!') {
    try {
      await navigator.clipboard.writeText(text);
      showToast(successMsg, 'success');
    } catch (err) {
      // Terugvaloptie
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      showToast(successMsg, 'success');
    }
  }

  // Tabblad Wisselen
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      const targetId = tab.dataset.tab;
      tabs.forEach(t => t.classList.remove('active'));
      tabPanes.forEach(p => p.classList.remove('active'));

      tab.classList.add('active');
      const targetPane = document.getElementById(`pane-${targetId}`);
      if (targetPane) targetPane.classList.add('active');
      state.currentTab = targetId;
    });
  });

  /* ==========================================================================
     Enkele CSR Generator Logica
     ========================================================================== */

  const singleForm = document.getElementById('single-csr-form');
  const keyTypeSelect = document.getElementById('single-key-type');
  const rsaOptionsGroup = document.getElementById('rsa-options-group');
  const eccOptionsGroup = document.getElementById('ecc-options-group');
  const singleResultCard = document.getElementById('single-result-card');
  const singleGenerateBtn = document.getElementById('single-generate-btn');
  const presetContainer = document.getElementById('preset-chips-container');

  // Sjablonen Knoppen Renderen
  function renderPresets() {
    presetContainer.innerHTML = '';
    presets.TEMPLATES.forEach(tmpl => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'preset-chip';
      btn.innerHTML = `<span class="preset-chip-title">${tmpl.name}</span>`;
      btn.title = tmpl.description;
      btn.addEventListener('click', () => applyPreset(tmpl));
      presetContainer.appendChild(btn);
    });
  }

  function applyPreset(tmpl) {
    const cfg = tmpl.config;
    document.getElementById('single-cn').value = cfg.commonName || '';
    keyTypeSelect.value = cfg.keyType;
    updateKeyAlgorithmOptions();

    if (cfg.keyType === 'RSA' && cfg.keySize) {
      document.getElementById('single-rsa-size').value = cfg.keySize;
    } else if (cfg.keyType === 'ECDSA' && cfg.namedCurve) {
      document.getElementById('single-ecc-curve').value = cfg.namedCurve;
    }

    if (cfg.hash) {
      document.getElementById('single-hash-alg').value = cfg.hash;
    }

    showToast(`Sjabloon geladen: ${tmpl.name}`, 'info');
  }

  // Sleutelalgoritme dropdown schakelaar
  function updateKeyAlgorithmOptions() {
    const val = keyTypeSelect.value;
    if (val === 'RSA') {
      rsaOptionsGroup.style.display = 'block';
      eccOptionsGroup.style.display = 'none';
    } else if (val === 'ECDSA') {
      rsaOptionsGroup.style.display = 'none';
      eccOptionsGroup.style.display = 'block';
    } else {
      rsaOptionsGroup.style.display = 'none';
      eccOptionsGroup.style.display = 'none';
    }
  }

  keyTypeSelect.addEventListener('change', updateKeyAlgorithmOptions);

  // Valideer dat de Common Name een geldig domein/URL is inclusief "www."
  function validateCommonName(cn) {
    if (!cn || !cn.trim()) {
      return { valid: false, error: 'Common Name (CN) is verplicht.' };
    }

    let cleaned = cn.trim();

    // Als de gebruiker een volledige URL met schema invoert (bijv. https://www.voorbeeld.nl/pad), extraheer de hostnaam
    if (/^https?:\/\//i.test(cleaned)) {
      try {
        const url = new URL(cleaned);
        cleaned = url.hostname;
      } catch (e) {
        cleaned = cleaned.replace(/^https?:\/\//i, '').split('/')[0].split('?')[0];
      }
    }

    // Verwijder eventuele afsluitende slashes, paden of poorten
    cleaned = cleaned.replace(/:\d+$/, '').replace(/\/+.*$/, '');

    // Moet "www." bevatten
    if (!cleaned.toLowerCase().includes('www.')) {
      return {
        valid: false,
        cleaned: `www.${cleaned}`,
        error: 'Common Name moet een geldige domeinnaam zijn inclusief "www." (bijv. www.voorbeeld.nl of https://www.voorbeeld.nl)'
      };
    }

    // Controleer domeinnaamformaat
    const domainPattern = /^(\*\.)?www\.[a-zA-Z0-9_\-]+(\.[a-zA-Z0-9_\-]+)+$/i;
    if (!domainPattern.test(cleaned)) {
      return {
        valid: false,
        cleaned,
        error: 'Common Name moet een geldig domeinformaat hebben met "www." (bijv. www.voorbeeld.nl)'
      };
    }

    return { valid: true, hostname: cleaned };
  }

  // Automatisch opschonen van CN bij verlaten invoerveld
  document.getElementById('single-cn').addEventListener('blur', (e) => {
    let cn = e.target.value.trim();
    if (!cn) return;

    if (/^https?:\/\//i.test(cn)) {
      try {
        cn = new URL(cn).hostname;
        e.target.value = cn;
      } catch (err) {}
    }
  });

  // Enkele CSR Formulier Verzenden
  singleForm.addEventListener('submit', async (e) => {
    e.preventDefault();

    const cnInput = document.getElementById('single-cn');
    const rawCn = cnInput.value.trim();
    const validation = validateCommonName(rawCn);

    if (!validation.valid) {
      showToast(validation.error, 'error', 5000);
      cnInput.focus();
      return;
    }

    const cn = validation.hostname;
    cnInput.value = cn;

    const org = document.getElementById('single-org').value.trim();
    const ou = document.getElementById('single-ou').value.trim();
    const country = document.getElementById('single-country').value.trim();
    const stateVal = document.getElementById('single-state').value.trim();
    const locality = document.getElementById('single-locality').value.trim();
    const email = document.getElementById('single-email').value.trim();

    const keyType = keyTypeSelect.value;
    const keySize = parseInt(document.getElementById('single-rsa-size').value, 10);
    const namedCurve = document.getElementById('single-ecc-curve').value;
    const hash = document.getElementById('single-hash-alg').value;

    singleGenerateBtn.disabled = true;
    singleGenerateBtn.innerHTML = '<span class="spinner"></span> Sleutelpaar & CSR Genereren...';

    try {
      const result = await cryptoEngine.createCSR({
        subject: {
          commonName: cn,
          organization: org,
          organizationalUnit: ou,
          country: country,
          state: stateVal,
          locality: locality,
          emailAddress: email
        },
        keyType,
        keySize,
        namedCurve,
        hash
      });

      state.single.lastResult = result;
      displaySingleResult(result);
      showToast('Certificaataanvraag en privésleutel succesvol gegenereerd!', 'success');

      // Scroll naar resultaatkaart
      singleResultCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    } catch (err) {
      console.error(err);
      showToast(`Generatie mislukt: ${err.message}`, 'error', 6000);
    } finally {
      singleGenerateBtn.disabled = false;
      singleGenerateBtn.innerHTML = '<span>⚡ Genereer CSR & Privésleutel</span>';
    }
  });

  // Toon Resultaat Kaart
  function displaySingleResult(result) {
    singleResultCard.style.display = 'block';

    const safeName = zipExporter.sanitizeFilename(result.metadata.commonName);
    document.getElementById('res-csr-filename').textContent = `${safeName}.csr`;
    document.getElementById('res-key-filename').textContent = `${safeName}.key`;
    document.getElementById('res-csr-pem').textContent = result.csrPem;
    document.getElementById('res-key-pem').textContent = result.privateKeyPem;

    document.getElementById('res-summary-cn').textContent = result.metadata.commonName;
    document.getElementById('res-summary-alg').textContent = result.metadata.keyDetails;
    document.getElementById('res-summary-hash').textContent = result.metadata.hashAlgorithm;
    document.getElementById('res-summary-time').textContent = `${result.metadata.generationTimeMs}ms`;

    const opensslCmd = `openssl req -text -noout -verify -in ${safeName}.csr`;
    document.getElementById('res-openssl-cmd').textContent = opensslCmd;
  }

  // Resultaat Actieknoppen
  document.getElementById('btn-copy-csr').addEventListener('click', () => {
    if (state.single.lastResult) copyToClipboard(state.single.lastResult.csrPem, 'CSR gekopieerd naar klembord!');
  });

  document.getElementById('btn-copy-key').addEventListener('click', () => {
    if (state.single.lastResult) copyToClipboard(state.single.lastResult.privateKeyPem, 'Privésleutel gekopieerd! (Houd deze strikt geheim)');
  });

  document.getElementById('btn-copy-openssl').addEventListener('click', () => {
    const cmd = document.getElementById('res-openssl-cmd').textContent;
    copyToClipboard(cmd, 'OpenSSL verificatiecommando gekopieerd!');
  });

  document.getElementById('btn-download-csr').addEventListener('click', () => {
    if (!state.single.lastResult) return;
    const safeName = zipExporter.sanitizeFilename(state.single.lastResult.metadata.commonName);
    zipExporter.downloadBlob(state.single.lastResult.csrPem, `${safeName}.csr`, 'application/pkcs10');
  });

  // Download CSR in een ZIP-bestand
  async function downloadCsrOnlyZip() {
    if (!state.single.lastResult) return;
    const btn = document.getElementById('btn-download-csr-zip');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> CSR verpakken in ZIP...';
    }

    try {
      const { blob, filename } = await zipExporter.createCsrOnlyZip(state.single.lastResult, {
        includeInfo: true
      });
      zipExporter.downloadBlob(blob, filename, 'application/zip');
      showToast(`Gedownload: ${filename} (CSR in ZIP-bestand)`, 'success');
    } catch (err) {
      showToast(`ZIP generatie mislukt: ${err.message}`, 'error');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = '<span>📦 Download CSR in ZIP (.csr in .zip)</span>';
      }
    }
  }

  document.getElementById('btn-download-csr-zip').addEventListener('click', downloadCsrOnlyZip);
  const quickCsrZipBtn = document.getElementById('btn-download-csr-zip-quick');
  if (quickCsrZipBtn) quickCsrZipBtn.addEventListener('click', downloadCsrOnlyZip);

  document.getElementById('btn-download-key').addEventListener('click', () => {
    if (!state.single.lastResult) return;
    const safeName = zipExporter.sanitizeFilename(state.single.lastResult.metadata.commonName);
    zipExporter.downloadBlob(state.single.lastResult.privateKeyPem, `${safeName}.key`, 'application/x-pem-file');
  });

  document.getElementById('btn-download-single-zip').addEventListener('click', async () => {
    if (!state.single.lastResult) return;
    const btn = document.getElementById('btn-download-single-zip');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Volledig pakket in ZIP verpakken...';

    try {
      const { blob, filename } = await zipExporter.createSingleZip(state.single.lastResult, {
        includeRsaPkcs1: true
      });
      zipExporter.downloadBlob(blob, filename, 'application/zip');
      showToast(`Gedownload: ${filename}`, 'success');
    } catch (err) {
      showToast(`ZIP generatie mislukt: ${err.message}`, 'error');
    } finally {
      btn.disabled = false;
      btn.innerHTML = '<span>📦 Download Volledig Pakket ZIP (.csr + .key + info.txt)</span>';
    }
  });

  /* ==========================================================================
     Batch / Bulk CSR Generator Logica
     ========================================================================== */

  const batchDomainsInput = document.getElementById('batch-domains-input');
  const batchCsvFileInput = document.getElementById('batch-file-input');
  const batchGenerateBtn = document.getElementById('batch-generate-btn');
  const batchProgressContainer = document.getElementById('batch-progress-container');
  const batchProgressBar = document.getElementById('batch-progress-bar');
  const batchProgressText = document.getElementById('batch-progress-text');
  const batchResultsTable = document.getElementById('batch-results-table');
  const batchResultsTbody = document.getElementById('batch-results-tbody');
  const batchDownloadZipBtn = document.getElementById('batch-download-zip-btn');
  const batchDownloadCsrZipBtn = document.getElementById('batch-download-csr-zip-btn');
  const batchKeyTypeSelect = document.getElementById('batch-key-type');
  const batchRsaGroup = document.getElementById('batch-rsa-group');
  const batchEccGroup = document.getElementById('batch-ecc-group');

  function updateBatchKeyOptions() {
    const val = batchKeyTypeSelect.value;
    if (val === 'RSA') {
      batchRsaGroup.style.display = 'block';
      batchEccGroup.style.display = 'none';
    } else {
      batchRsaGroup.style.display = 'none';
      batchEccGroup.style.display = 'block';
    }
  }
  batchKeyTypeSelect.addEventListener('change', updateBatchKeyOptions);

  // Bestandsupload parsing
  batchCsvFileInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (evt) => {
      batchDomainsInput.value = evt.target.result;
      showToast(`Bestand geladen: ${file.name}`, 'info');
    };
    reader.readAsText(file);
  });

  // Tekstregels of CSV parsen naar domeinobjecten
  function parseBatchInput(text) {
    const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const items = [];

    for (const line of lines) {
      if (line.startsWith('#') || line.toLowerCase().startsWith('common name') || line.toLowerCase().startsWith('domein')) continue;

      let cn = '';
      let org = '';
      let country = '';

      if (line.includes(',')) {
        // CSV formaat: CN, [Organisatie], [Land]
        const parts = line.split(',').map(p => p.trim().replace(/^"|"$/g, ''));
        cn = parts[0];
        org = parts[1] || '';
        country = parts[2] || '';
      } else {
        cn = line;
      }

      if (!cn) continue;

      const valRes = validateCommonName(cn);
      const cleanCn = valRes.valid ? valRes.hostname : (valRes.cleaned || (cn.startsWith('www.') ? cn : `www.${cn}`));

      items.push({ commonName: cleanCn, org, country });
    }
    return items;
  }

  // Batch Generatie Uitvoeren
  batchGenerateBtn.addEventListener('click', async () => {
    const text = batchDomainsInput.value.trim();
    if (!text) {
      showToast('Voer ten minste één domeinnaam in of upload een lijst.', 'error');
      batchDomainsInput.focus();
      return;
    }

    const items = parseBatchInput(text);
    if (items.length === 0) {
      showToast('Geen geldige domeinnamen gevonden in de invoer.', 'error');
      return;
    }

    state.batch.items = items;
    state.batch.results = [];
    state.batch.isProcessing = true;

    batchGenerateBtn.disabled = true;
    batchProgressContainer.style.display = 'block';
    batchResultsTable.style.display = 'table';
    batchResultsTbody.innerHTML = '';
    if (batchDownloadZipBtn) batchDownloadZipBtn.style.display = 'none';
    if (batchDownloadCsrZipBtn) batchDownloadCsrZipBtn.style.display = 'none';

    const defaultOrg = document.getElementById('batch-org').value.trim();
    const defaultOu = document.getElementById('batch-ou').value.trim();
    const defaultCountry = document.getElementById('batch-country').value.trim();
    const defaultState = document.getElementById('batch-state').value.trim();
    const defaultLocality = document.getElementById('batch-locality').value.trim();

    const keyType = batchKeyTypeSelect.value;
    const keySize = parseInt(document.getElementById('batch-rsa-size').value, 10);
    const namedCurve = document.getElementById('batch-ecc-curve').value;
    const hash = document.getElementById('batch-hash-alg').value;

    const total = items.length;
    let completed = 0;

    for (let i = 0; i < total; i++) {
      const item = items[i];
      batchProgressText.textContent = `Genereren ${i + 1} van ${total}: ${item.commonName}...`;
      batchProgressBar.style.width = `${Math.round(((i + 1) / total) * 100)}%`;

      try {
        const result = await cryptoEngine.createCSR({
          subject: {
            commonName: item.commonName,
            organization: item.org || defaultOrg,
            organizationalUnit: defaultOu,
            country: item.country || defaultCountry,
            state: defaultState,
            locality: defaultLocality
          },
          keyType,
          keySize,
          namedCurve,
          hash
        });

        state.batch.results.push(result);
        completed++;

        // Regel toevoegen aan tabel
        const row = document.createElement('tr');
        row.innerHTML = `
          <td><strong>${item.commonName}</strong></td>
          <td>${result.metadata.keyDetails}</td>
          <td><span class="badge badge-success">Gegenereerd (${result.metadata.generationTimeMs}ms)</span></td>
          <td class="table-actions">
            <button type="button" class="btn-sm btn-outline" data-action="copy-csr" data-index="${state.batch.results.length - 1}">Kopieer CSR</button>
            <button type="button" class="btn-sm btn-cyan" data-action="download-csr-zip" data-index="${state.batch.results.length - 1}">ZIP CSR</button>
            <button type="button" class="btn-sm btn-primary" data-action="download-zip" data-index="${state.batch.results.length - 1}">Volledige ZIP</button>
          </td>
        `;

        row.querySelector('[data-action="copy-csr"]').addEventListener('click', () => {
          copyToClipboard(result.csrPem, `CSR voor ${item.commonName} gekopieerd!`);
        });
        row.querySelector('[data-action="download-csr-zip"]').addEventListener('click', async () => {
          const { blob, filename } = await zipExporter.createCsrOnlyZip(result);
          zipExporter.downloadBlob(blob, filename, 'application/zip');
        });
        row.querySelector('[data-action="download-zip"]').addEventListener('click', async () => {
          const { blob, filename } = await zipExporter.createSingleZip(result);
          zipExporter.downloadBlob(blob, filename, 'application/zip');
        });

        batchResultsTbody.appendChild(row);

      } catch (err) {
        console.error(`Fout bij genereren van ${item.commonName}`, err);
        const row = document.createElement('tr');
        row.innerHTML = `
          <td><strong>${item.commonName}</strong></td>
          <td>-</td>
          <td><span class="badge badge-error">Mislukt: ${err.message}</span></td>
          <td>-</td>
        `;
        batchResultsTbody.appendChild(row);
      }
    }

    batchProgressText.textContent = `${completed} van ${total} certificaataanvragen succesvol voltooid!`;
    batchGenerateBtn.disabled = false;
    state.batch.isProcessing = false;

    if (state.batch.results.length > 0) {
      if (batchDownloadCsrZipBtn) batchDownloadCsrZipBtn.style.display = 'inline-flex';
      if (batchDownloadZipBtn) batchDownloadZipBtn.style.display = 'inline-flex';
      showToast(`Batch-generatie voltooid! ${completed} certificaten aangemaakt.`, 'success');
    }
  });

  // Download Gecombineerd Alleen CSR's ZIP-archief
  if (batchDownloadCsrZipBtn) {
    batchDownloadCsrZipBtn.addEventListener('click', async () => {
      if (state.batch.results.length === 0) return;

      batchDownloadCsrZipBtn.disabled = true;
      batchDownloadCsrZipBtn.innerHTML = '<span class="spinner"></span> CSR\'s verpakken in ZIP...';

      const structure = document.getElementById('batch-zip-structure').value;

      try {
        const { blob, filename } = await zipExporter.createBatchCsrOnlyZip(state.batch.results, {
          structure: structure
        });
        zipExporter.downloadBlob(blob, filename, 'application/zip');
        showToast(`Gedownload: ${filename} (Alle CSR's in ZIP)`, 'success');
      } catch (err) {
        showToast(`Batch CSR ZIP mislukt: ${err.message}`, 'error');
      } finally {
        batchDownloadCsrZipBtn.disabled = false;
        batchDownloadCsrZipBtn.innerHTML = '<span>📦 Download Alle CSR\'s in ZIP-archief</span>';
      }
    });
  }

  // Download Gecombineerd Volledig ZIP-archief
  batchDownloadZipBtn.addEventListener('click', async () => {
    if (state.batch.results.length === 0) return;

    batchDownloadZipBtn.disabled = true;
    batchDownloadZipBtn.innerHTML = '<span class="spinner"></span> Certificaten verpakken in ZIP...';

    const structure = document.getElementById('batch-zip-structure').value;

    try {
      const { blob, filename } = await zipExporter.createBatchZip(state.batch.results, {
        structure: structure
      });
      zipExporter.downloadBlob(blob, filename, 'application/zip');
      showToast(`Gedownload: ${filename}`, 'success');
    } catch (err) {
      showToast(`Batch ZIP mislukt: ${err.message}`, 'error');
    } finally {
      batchDownloadZipBtn.disabled = false;
      batchDownloadZipBtn.innerHTML = '<span>📦 Download Volledig Archief ZIP (.csr + .key)</span>';
    }
  });

  /* ==========================================================================
     CSR Inspecteur & Decoder Logica
     ========================================================================= */

  const inspectInput = document.getElementById('inspect-csr-input');
  const inspectBtn = document.getElementById('inspect-decode-btn');
  const inspectFileDrop = document.getElementById('inspect-dropzone');
  const inspectFileInput = document.getElementById('inspect-file-input');
  const inspectResultCard = document.getElementById('inspect-result-card');

  async function performInspection(csrText) {
    if (!csrText || !csrText.trim()) {
      showToast('Plak een CSR of upload een .csr-bestand.', 'error');
      return;
    }

    inspectBtn.disabled = true;
    inspectBtn.innerHTML = '<span class="spinner"></span> ASN.1 Structuur Inspecteren...';

    try {
      const decoded = await csrDecoder.decode(csrText.trim());
      displayInspectionResults(decoded);
      showToast('CSR succesvol gedecodeerd en handtekening geverifieerd!', 'success');
      inspectResultCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } catch (err) {
      console.error(err);
      showToast(`Decoderen mislukt: ${err.message}`, 'error', 6000);
      inspectResultCard.style.display = 'none';
    } finally {
      inspectBtn.disabled = false;
      inspectBtn.innerHTML = '<span>🔍 Inspecteer & Verifieer CSR</span>';
    }
  }

  function displayInspectionResults(d) {
    inspectResultCard.style.display = 'block';

    // Handtekening statusbadge
    const sigBadge = document.getElementById('inspect-sig-badge');
    if (d.signatureValid === true) {
      sigBadge.className = 'badge badge-success badge-lg';
      sigBadge.innerHTML = '✓ Zelfondertekening Geverifieerd (OK)';
    } else if (d.signatureValid === false) {
      sigBadge.className = 'badge badge-error badge-lg';
      sigBadge.innerHTML = '✕ Handtekeningverificatie Mislukt';
    } else {
      sigBadge.className = 'badge badge-warning badge-lg';
      sigBadge.innerHTML = 'ℹ Zelfondertekening Niet Geverifieerd';
    }

    document.getElementById('inspect-cn').textContent = d.subject.commonName || '(Geen)';
    document.getElementById('inspect-org').textContent = d.subject.organization || '(Geen)';
    document.getElementById('inspect-ou').textContent = d.subject.organizationalUnit || '(Geen)';
    document.getElementById('inspect-country').textContent = d.subject.country || '(Geen)';
    document.getElementById('inspect-state').textContent = d.subject.state || '(Geen)';
    document.getElementById('inspect-locality').textContent = d.subject.locality || '(Geen)';
    document.getElementById('inspect-email').textContent = d.subject.emailAddress || '(Geen)';

    document.getElementById('inspect-pubkey-alg').textContent = d.publicKeyInfo.details || d.publicKeyInfo.algorithm;
    document.getElementById('inspect-sig-alg').textContent = d.signatureInfo.name || d.signatureInfo.oid;

    // Hex Handtekening
    document.getElementById('inspect-sig-hex').textContent = d.signatureHex;
  }

  inspectBtn.addEventListener('click', () => performInspection(inspectInput.value));

  // Dropzone drag & drop
  inspectFileDrop.addEventListener('dragover', (e) => {
    e.preventDefault();
    inspectFileDrop.classList.add('drag-active');
  });

  inspectFileDrop.addEventListener('dragleave', () => {
    inspectFileDrop.classList.remove('drag-active');
  });

  inspectFileDrop.addEventListener('drop', (e) => {
    e.preventDefault();
    inspectFileDrop.classList.remove('drag-active');
    const file = e.dataTransfer.files[0];
    if (file) handleInspectFile(file);
  });

  inspectFileDrop.addEventListener('click', () => inspectFileInput.click());
  inspectFileInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (file) handleInspectFile(file);
  });

  function handleInspectFile(file) {
    const reader = new FileReader();
    reader.onload = (e) => {
      inspectInput.value = e.target.result;
      performInspection(e.target.result);
    };
    reader.readAsText(file);
  }

  // Sneltoetsen: Ctrl/Cmd + Enter om generatie te starten
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      if (state.currentTab === 'single') {
        singleGenerateBtn.click();
      } else if (state.currentTab === 'batch') {
        batchGenerateBtn.click();
      } else if (state.currentTab === 'inspect') {
        inspectBtn.click();
      }
    }
  });

  // Initiële opstart
  populateCountryDropdowns();
  renderPresets();
  updateKeyAlgorithmOptions();
  updateBatchKeyOptions();
});
