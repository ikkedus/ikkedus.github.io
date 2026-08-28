/**
 * Main Application Controller for GitHub Pages CSR & Key Generator.
 */

document.addEventListener('DOMContentLoaded', () => {
  'use strict';

  // Initialize components
  const cryptoEngine = new window.CryptoEngine();
  const csrDecoder = new window.CSRDecoder();
  const zipExporter = new window.ZipExporter();
  const presets = window.CSR_PRESETS;

  // State
  const state = {
    currentTab: 'single',
    single: {
      sans: [
        { type: 'dns', value: 'example.com' },
        { type: 'dns', value: 'www.example.com' }
      ],
      lastResult: null
    },
    batch: {
      items: [],
      results: [],
      isProcessing: false
    }
  };

  // DOM Elements
  const tabs = document.querySelectorAll('.nav-tab');
  const tabPanes = document.querySelectorAll('.tab-pane');
  const toastContainer = document.getElementById('toast-container');

  // Populate Country dropdowns
  function populateCountryDropdowns() {
    const countrySelects = document.querySelectorAll('select[name="country"]');
    countrySelects.forEach(select => {
      select.innerHTML = '<option value="">Select Country (Optional)</option>';
      presets.COUNTRIES.forEach(c => {
        const opt = document.createElement('option');
        opt.value = c.code;
        opt.textContent = `${c.code} - ${c.name}`;
        select.appendChild(opt);
      });
    });
  }

  // Toast Notification System
  function showToast(message, type = 'info', duration = 3500) {
    const toast = document.createElement('div');
    toast.className = `toast toast-${type} animate-slide-in`;

    const icon = type === 'success' ? '✓' : (type === 'error' ? '✕' : 'ℹ');
    toast.innerHTML = `
      <span class="toast-icon">${icon}</span>
      <span class="toast-message">${message}</span>
      <button class="toast-close" aria-label="Close">&times;</button>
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

  // Copy to Clipboard
  async function copyToClipboard(text, successMsg = 'Copied to clipboard!') {
    try {
      await navigator.clipboard.writeText(text);
      showToast(successMsg, 'success');
    } catch (err) {
      // Fallback
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      showToast(successMsg, 'success');
    }
  }

  // Tab Switching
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
     Single CSR Generator Logic
     ========================================================================== */

  const singleForm = document.getElementById('single-csr-form');
  const keyTypeSelect = document.getElementById('single-key-type');
  const rsaOptionsGroup = document.getElementById('rsa-options-group');
  const eccOptionsGroup = document.getElementById('ecc-options-group');
  const sanListEl = document.getElementById('single-san-list');
  const sanInput = document.getElementById('single-san-input');
  const sanTypeSelect = document.getElementById('single-san-type');
  const addSanBtn = document.getElementById('single-add-san-btn');
  const singleResultCard = document.getElementById('single-result-card');
  const singleGenerateBtn = document.getElementById('single-generate-btn');
  const presetContainer = document.getElementById('preset-chips-container');

  // Render Preset Buttons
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

    if (cfg.sans) {
      state.single.sans = [...cfg.sans];
      renderSingleSans();
    }

    showToast(`Loaded preset: ${tmpl.name}`, 'info');
  }

  // Key Algorithm Dropdown Switcher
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

  // SAN Chips Management
  function renderSingleSans() {
    sanListEl.innerHTML = '';
    if (state.single.sans.length === 0) {
      sanListEl.innerHTML = '<span class="empty-san-hint">No SAN entries. Common Name will be used as primary identifier.</span>';
      return;
    }

    state.single.sans.forEach((san, index) => {
      const chip = document.createElement('div');
      chip.className = 'san-chip';
      chip.innerHTML = `
        <span class="san-tag-type">${san.type.toUpperCase()}</span>
        <span class="san-tag-val">${san.value}</span>
        <button type="button" class="san-remove-btn" data-index="${index}" title="Remove SAN">&times;</button>
      `;
      chip.querySelector('.san-remove-btn').addEventListener('click', (e) => {
        e.stopPropagation();
        state.single.sans.splice(index, 1);
        renderSingleSans();
      });
      sanListEl.appendChild(chip);
    });
  }

  function addSanFromInput() {
    const val = sanInput.value.trim();
    const type = sanTypeSelect.value;
    if (!val) return;

    // Split on comma or space if user pasted multiple
    const tokens = val.split(/[,\s]+/).filter(Boolean);
    tokens.forEach(tok => {
      const exists = state.single.sans.some(s => s.type === type && s.value.toLowerCase() === tok.toLowerCase());
      if (!exists) {
        state.single.sans.push({ type, value: tok });
      }
    });

    sanInput.value = '';
    renderSingleSans();
  }

  addSanBtn.addEventListener('click', addSanFromInput);
  sanInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addSanFromInput();
    }
  });

  // Validate that Common Name is a valid domain/URL including "www."
  function validateCommonName(cn) {
    if (!cn || !cn.trim()) {
      return { valid: false, error: 'Common Name (CN) is required.' };
    }

    let cleaned = cn.trim();

    // If user entered a full URL with scheme (e.g. https://www.example.com/path), extract hostname
    if (/^https?:\/\//i.test(cleaned)) {
      try {
        const url = new URL(cleaned);
        cleaned = url.hostname;
      } catch (e) {
        cleaned = cleaned.replace(/^https?:\/\//i, '').split('/')[0].split('?')[0];
      }
    }

    // Remove any trailing slashes, paths or ports
    cleaned = cleaned.replace(/:\d+$/, '').replace(/\/+.*$/, '');

    // Must include "www."
    if (!cleaned.toLowerCase().includes('www.')) {
      return {
        valid: false,
        cleaned: `www.${cleaned}`,
        error: 'Common Name must be a valid URL/domain including "www." (e.g., www.example.com or https://www.example.com)'
      };
    }

    // Check valid domain format with www.
    const domainPattern = /^(\*\.)?www\.[a-zA-Z0-9_\-]+(\.[a-zA-Z0-9_\-]+)+$/i;
    if (!domainPattern.test(cleaned)) {
      return {
        valid: false,
        cleaned,
        error: 'Common Name must be a valid domain formatted with "www." (e.g., www.example.com)'
      };
    }

    return { valid: true, hostname: cleaned };
  }

  // Auto-suggest CN as SAN & auto-format www.
  document.getElementById('single-cn').addEventListener('blur', (e) => {
    let cn = e.target.value.trim();
    if (!cn) return;

    // If user pasted full URL, clean to hostname
    if (/^https?:\/\//i.test(cn)) {
      try {
        cn = new URL(cn).hostname;
        e.target.value = cn;
      } catch (err) {}
    }

    if (cn && state.single.sans.length === 0) {
      state.single.sans.push({ type: 'dns', value: cn });
      renderSingleSans();
    }
  });

  // Handle Single CSR Generation Form Submit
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
    cnInput.value = cn; // update input with cleaned hostname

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
    singleGenerateBtn.innerHTML = '<span class="spinner"></span> Generating Keypair & CSR...';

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
        san: state.single.sans,
        keyType,
        keySize,
        namedCurve,
        hash
      });

      state.single.lastResult = result;
      displaySingleResult(result);
      showToast('Certificate Request & Private Key generated successfully!', 'success');

      // Scroll to result card
      singleResultCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    } catch (err) {
      console.error(err);
      showToast(`Generation failed: ${err.message}`, 'error', 6000);
    } finally {
      singleGenerateBtn.disabled = false;
      singleGenerateBtn.innerHTML = '<span>⚡ Generate CSR & Private Key</span>';
    }
  });

  // Display Single Result Card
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

  // Single Result Action Buttons
  document.getElementById('btn-copy-csr').addEventListener('click', () => {
    if (state.single.lastResult) copyToClipboard(state.single.lastResult.csrPem, 'CSR copied to clipboard!');
  });

  document.getElementById('btn-copy-key').addEventListener('click', () => {
    if (state.single.lastResult) copyToClipboard(state.single.lastResult.privateKeyPem, 'Private key copied to clipboard! (Keep it secret)');
  });

  document.getElementById('btn-copy-openssl').addEventListener('click', () => {
    const cmd = document.getElementById('res-openssl-cmd').textContent;
    copyToClipboard(cmd, 'OpenSSL verify command copied!');
  });

  document.getElementById('btn-download-csr').addEventListener('click', () => {
    if (!state.single.lastResult) return;
    const safeName = zipExporter.sanitizeFilename(state.single.lastResult.metadata.commonName);
    zipExporter.downloadBlob(state.single.lastResult.csrPem, `${safeName}.csr`, 'application/pkcs10');
  });

  // Download CSR inside ZIP
  async function downloadCsrOnlyZip() {
    if (!state.single.lastResult) return;
    const btn = document.getElementById('btn-download-csr-zip');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> Archiving CSR in ZIP...';
    }

    try {
      const { blob, filename } = await zipExporter.createCsrOnlyZip(state.single.lastResult, {
        includeInfo: true
      });
      zipExporter.downloadBlob(blob, filename, 'application/zip');
      showToast(`Downloaded ${filename} (CSR in ZIP archive)`, 'success');
    } catch (err) {
      showToast(`CSR ZIP failed: ${err.message}`, 'error');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = '<span>📦 Download CSR in ZIP (.csr inside .zip)</span>';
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
    btn.innerHTML = '<span class="spinner"></span> Archiving Full ZIP...';

    try {
      const { blob, filename } = await zipExporter.createSingleZip(state.single.lastResult, {
        includeRsaPkcs1: true
      });
      zipExporter.downloadBlob(blob, filename, 'application/zip');
      showToast(`Downloaded ${filename}`, 'success');
    } catch (err) {
      showToast(`ZIP generation failed: ${err.message}`, 'error');
    } finally {
      btn.disabled = false;
      btn.innerHTML = '<span>📦 Download Full Package ZIP (.csr + .key + info.txt)</span>';
    }
  });

  /* ==========================================================================
     Batch / Bulk CSR Generator Logic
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

  // File Upload parsing
  batchCsvFileInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (evt) => {
      batchDomainsInput.value = evt.target.result;
      showToast(`Loaded ${file.name}`, 'info');
    };
    reader.readAsText(file);
  });

  // Parse lines/CSV into domain items (ensuring valid www. URLs)
  function parseBatchInput(text) {
    const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const items = [];

    for (const line of lines) {
      if (line.startsWith('#') || line.toLowerCase().startsWith('common name')) continue;

      let cn = '';
      let sanStr = '';
      let org = '';
      let country = '';

      if (line.includes(',')) {
        // CSV row format: CN, [SAN1;SAN2], [Org], [Country]
        const parts = line.split(',').map(p => p.trim().replace(/^"|"$/g, ''));
        cn = parts[0];
        sanStr = parts[1] || '';
        org = parts[2] || '';
        country = parts[3] || '';
      } else {
        cn = line;
      }

      if (!cn) continue;

      // Ensure domain is a valid URL/domain with www.
      const valRes = validateCommonName(cn);
      const cleanCn = valRes.valid ? valRes.hostname : (valRes.cleaned || (cn.startsWith('www.') ? cn : `www.${cn}`));

      const sans = sanStr ? sanStr.split(';').map(s => {
        s = s.trim();
        return { type: s.includes(':') ? s.split(':')[0] : 'dns', value: s.includes(':') ? s.split(':')[1] : s };
      }) : [{ type: 'dns', value: cleanCn }];

      items.push({ commonName: cleanCn, sans, org, country });
    }
    return items;
  }

  const batchDownloadCsrZipBtn = document.getElementById('batch-download-csr-zip-btn');

  // Handle Batch Generation
  batchGenerateBtn.addEventListener('click', async () => {
    const text = batchDomainsInput.value.trim();
    if (!text) {
      showToast('Please enter at least one domain or upload a list.', 'error');
      batchDomainsInput.focus();
      return;
    }

    const items = parseBatchInput(text);
    if (items.length === 0) {
      showToast('No valid domains found in input.', 'error');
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
      batchProgressText.textContent = `Generating ${i + 1} of ${total}: ${item.commonName}...`;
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
          san: item.sans,
          keyType,
          keySize,
          namedCurve,
          hash
        });

        state.batch.results.push(result);
        completed++;

        // Add row to table
        const row = document.createElement('tr');
        row.innerHTML = `
          <td><strong>${item.commonName}</strong></td>
          <td>${result.metadata.keyDetails}</td>
          <td><span class="badge badge-success">Generated (${result.metadata.generationTimeMs}ms)</span></td>
          <td class="table-actions">
            <button type="button" class="btn-sm btn-outline" data-action="copy-csr" data-index="${state.batch.results.length - 1}">Copy CSR</button>
            <button type="button" class="btn-sm btn-cyan" data-action="download-csr-zip" data-index="${state.batch.results.length - 1}">ZIP CSR</button>
            <button type="button" class="btn-sm btn-primary" data-action="download-zip" data-index="${state.batch.results.length - 1}">Full ZIP</button>
          </td>
        `;

        row.querySelector('[data-action="copy-csr"]').addEventListener('click', () => {
          copyToClipboard(result.csrPem, `CSR for ${item.commonName} copied!`);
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
        console.error(`Error generating ${item.commonName}`, err);
        const row = document.createElement('tr');
        row.innerHTML = `
          <td><strong>${item.commonName}</strong></td>
          <td>-</td>
          <td><span class="badge badge-error">Failed: ${err.message}</span></td>
          <td>-</td>
        `;
        batchResultsTbody.appendChild(row);
      }
    }

    batchProgressText.textContent = `Completed ${completed} of ${total} certificate requests!`;
    batchGenerateBtn.disabled = false;
    state.batch.isProcessing = false;

    if (state.batch.results.length > 0) {
      if (batchDownloadCsrZipBtn) batchDownloadCsrZipBtn.style.display = 'inline-flex';
      if (batchDownloadZipBtn) batchDownloadZipBtn.style.display = 'inline-flex';
      showToast(`Batch generation complete! Generated ${completed} certificates.`, 'success');
    }
  });

  // Download Unified Batch CSRs Only ZIP
  if (batchDownloadCsrZipBtn) {
    batchDownloadCsrZipBtn.addEventListener('click', async () => {
      if (state.batch.results.length === 0) return;

      batchDownloadCsrZipBtn.disabled = true;
      batchDownloadCsrZipBtn.innerHTML = '<span class="spinner"></span> Archiving All CSRs into ZIP...';

      const structure = document.getElementById('batch-zip-structure').value;

      try {
        const { blob, filename } = await zipExporter.createBatchCsrOnlyZip(state.batch.results, {
          structure: structure
        });
        zipExporter.downloadBlob(blob, filename, 'application/zip');
        showToast(`Downloaded ${filename} (All CSRs in ZIP)`, 'success');
      } catch (err) {
        showToast(`Batch CSR ZIP failed: ${err.message}`, 'error');
      } finally {
        batchDownloadCsrZipBtn.disabled = false;
        batchDownloadCsrZipBtn.innerHTML = '<span>📦 Download All CSRs in ZIP Archive</span>';
      }
    });
  }

  // Download Unified Batch Full ZIP
  batchDownloadZipBtn.addEventListener('click', async () => {
    if (state.batch.results.length === 0) return;

    batchDownloadZipBtn.disabled = true;
    batchDownloadZipBtn.innerHTML = '<span class="spinner"></span> Packaging All Certificates in ZIP...';

    const structure = document.getElementById('batch-zip-structure').value;

    try {
      const { blob, filename } = await zipExporter.createBatchZip(state.batch.results, {
        structure: structure
      });
      zipExporter.downloadBlob(blob, filename, 'application/zip');
      showToast(`Downloaded ${filename}`, 'success');
    } catch (err) {
      showToast(`Batch ZIP failed: ${err.message}`, 'error');
    } finally {
      batchDownloadZipBtn.disabled = false;
      batchDownloadZipBtn.innerHTML = '<span>📦 Download Full Archive ZIP (.csr + .key)</span>';
    }
  });

  /* ==========================================================================
     CSR Inspector & Decoder Logic
     ========================================================================== */

  const inspectInput = document.getElementById('inspect-csr-input');
  const inspectBtn = document.getElementById('inspect-decode-btn');
  const inspectFileDrop = document.getElementById('inspect-dropzone');
  const inspectFileInput = document.getElementById('inspect-file-input');
  const inspectResultCard = document.getElementById('inspect-result-card');

  async function performInspection(csrText) {
    if (!csrText || !csrText.trim()) {
      showToast('Please paste a CSR or upload a .csr file.', 'error');
      return;
    }

    inspectBtn.disabled = true;
    inspectBtn.innerHTML = '<span class="spinner"></span> Inspecting ASN.1 Structure...';

    try {
      const decoded = await csrDecoder.decode(csrText.trim());
      displayInspectionResults(decoded);
      showToast('CSR decoded and signature verified!', 'success');
      inspectResultCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } catch (err) {
      console.error(err);
      showToast(`Decoding failed: ${err.message}`, 'error', 6000);
      inspectResultCard.style.display = 'none';
    } finally {
      inspectBtn.disabled = false;
      inspectBtn.innerHTML = '<span>🔍 Inspect & Verify CSR</span>';
    }
  }

  function displayInspectionResults(d) {
    inspectResultCard.style.display = 'block';

    // Signature status badge
    const sigBadge = document.getElementById('inspect-sig-badge');
    if (d.signatureValid === true) {
      sigBadge.className = 'badge badge-success badge-lg';
      sigBadge.innerHTML = '✓ Self-Signature Verified OK';
    } else if (d.signatureValid === false) {
      sigBadge.className = 'badge badge-error badge-lg';
      sigBadge.innerHTML = '✕ Signature Verification Failed';
    } else {
      sigBadge.className = 'badge badge-warning badge-lg';
      sigBadge.innerHTML = 'ℹ Self-Signature Not Verified';
    }

    document.getElementById('inspect-cn').textContent = d.subject.commonName || '(None)';
    document.getElementById('inspect-org').textContent = d.subject.organization || '(None)';
    document.getElementById('inspect-ou').textContent = d.subject.organizationalUnit || '(None)';
    document.getElementById('inspect-country').textContent = d.subject.country || '(None)';
    document.getElementById('inspect-state').textContent = d.subject.state || '(None)';
    document.getElementById('inspect-locality').textContent = d.subject.locality || '(None)';
    document.getElementById('inspect-email').textContent = d.subject.emailAddress || '(None)';

    document.getElementById('inspect-pubkey-alg').textContent = d.publicKeyInfo.details || d.publicKeyInfo.algorithm;
    document.getElementById('inspect-sig-alg').textContent = d.signatureInfo.name || d.signatureInfo.oid;

    // SAN list
    const sanContainer = document.getElementById('inspect-san-list');
    sanContainer.innerHTML = '';
    if (d.extensions.san && d.extensions.san.length > 0) {
      d.extensions.san.forEach(s => {
        const chip = document.createElement('div');
        chip.className = 'san-chip';
        chip.innerHTML = `<span class="san-tag-type">${s.type}</span><span class="san-tag-val">${s.value}</span>`;
        sanContainer.appendChild(chip);
      });
    } else {
      sanContainer.innerHTML = '<span class="text-muted">No Subject Alternative Names (SAN) found.</span>';
    }

    // Hex Signature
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

  // Keyboard Shortcuts: Ctrl/Cmd + Enter to trigger generation on active tab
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

  // Initial setup
  populateCountryDropdowns();
  renderPresets();
  renderSingleSans();
  updateKeyAlgorithmOptions();
  updateBatchKeyOptions();
});
