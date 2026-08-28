/**
 * Presets and Country Codes Database for CSR Generator
 */

(function (global) {
  'use strict';

  const COUNTRIES = [
    { code: 'US', name: 'United States' },
    { code: 'GB', name: 'United Kingdom' },
    { code: 'CA', name: 'Canada' },
    { code: 'DE', name: 'Germany' },
    { code: 'FR', name: 'France' },
    { code: 'AU', name: 'Australia' },
    { code: 'JP', name: 'Japan' },
    { code: 'NL', name: 'Netherlands' },
    { code: 'CH', name: 'Switzerland' },
    { code: 'SE', name: 'Sweden' },
    { code: 'SG', name: 'Singapore' },
    { code: 'IN', name: 'India' },
    { code: 'BR', name: 'Brazil' },
    { code: 'ES', name: 'Spain' },
    { code: 'IT', name: 'Italy' },
    { code: 'IE', name: 'Ireland' },
    { code: 'AT', name: 'Austria' },
    { code: 'BE', name: 'Belgium' },
    { code: 'DK', name: 'Denmark' },
    { code: 'FI', name: 'Finland' },
    { code: 'NO', name: 'Norway' },
    { code: 'NZ', name: 'New Zealand' },
    { code: 'PL', name: 'Poland' },
    { code: 'PT', name: 'Portugal' },
    { code: 'ZA', name: 'South Africa' },
    { code: 'AE', name: 'United Arab Emirates' },
    { code: 'AR', name: 'Argentina' },
    { code: 'CL', name: 'Chile' },
    { code: 'CO', name: 'Colombia' },
    { code: 'CZ', name: 'Czech Republic' },
    { code: 'EE', name: 'Estonia' },
    { code: 'GR', name: 'Greece' },
    { code: 'HK', name: 'Hong Kong' },
    { code: 'HU', name: 'Hungary' },
    { code: 'ID', name: 'Indonesia' },
    { code: 'IL', name: 'Israel' },
    { code: 'IS', name: 'Iceland' },
    { code: 'KR', name: 'South Korea' },
    { code: 'LU', name: 'Luxembourg' },
    { code: 'MX', name: 'Mexico' },
    { code: 'MY', name: 'Malaysia' },
    { code: 'PH', name: 'Philippines' },
    { code: 'RO', name: 'Romania' },
    { code: 'SA', name: 'Saudi Arabia' },
    { code: 'TH', name: 'Thailand' },
    { code: 'TR', name: 'Turkey' },
    { code: 'TW', name: 'Taiwan' },
    { code: 'UA', name: 'Ukraine' },
    { code: 'VN', name: 'Vietnam' }
  ];

  const TEMPLATES = [
    {
      id: 'web-standard',
      name: 'Standard Web TLS (RSA 2048)',
      icon: 'globe',
      description: 'Industry-standard SSL/TLS certificate for regular websites and web apps.',
      config: {
        keyType: 'RSA',
        keySize: 2048,
        hash: 'SHA-256',
        commonName: 'www.example.com',
        sans: [
          { type: 'dns', value: 'www.example.com' },
          { type: 'dns', value: 'example.com' }
        ]
      }
    },
    {
      id: 'web-modern-ecc',
      name: 'Modern Fast Web (ECDSA P-256)',
      icon: 'zap',
      description: 'Fast TLS handshake with smaller key size and modern elliptic curve cryptography.',
      config: {
        keyType: 'ECDSA',
        namedCurve: 'P-256',
        hash: 'SHA-256',
        commonName: 'www.api.example.com',
        sans: [
          { type: 'dns', value: 'www.api.example.com' },
          { type: 'dns', value: 'api.example.com' }
        ]
      }
    },
    {
      id: 'wildcard',
      name: 'Wildcard Certificate (*.www.domain.com)',
      icon: 'shield',
      description: 'Protects a root www domain and subdomains with a single certificate request.',
      config: {
        keyType: 'RSA',
        keySize: 2048,
        hash: 'SHA-256',
        commonName: 'www.example.com',
        sans: [
          { type: 'dns', value: 'www.example.com' },
          { type: 'dns', value: '*.www.example.com' },
          { type: 'dns', value: 'example.com' }
        ]
      }
    },
    {
      id: 'multi-san',
      name: 'Multi-Service Cluster (SAN)',
      icon: 'layers',
      description: 'Multi-SAN certificate for web, API, CDN, and local IP endpoints.',
      config: {
        keyType: 'RSA',
        keySize: 3072,
        hash: 'SHA-384',
        commonName: 'www.cloud.example.com',
        sans: [
          { type: 'dns', value: 'www.cloud.example.com' },
          { type: 'dns', value: 'www.api.example.com' },
          { type: 'dns', value: 'www.auth.example.com' },
          { type: 'ip', value: '127.0.0.1' }
        ]
      }
    },
    {
      id: 'enterprise-high',
      name: 'Enterprise High-Security (RSA 4096)',
      icon: 'lock',
      description: 'Maximum key strength with SHA-512 for high-compliance environments.',
      config: {
        keyType: 'RSA',
        keySize: 4096,
        hash: 'SHA-512',
        commonName: 'www.vault.example.com',
        sans: [
          { type: 'dns', value: 'www.vault.example.com' }
        ]
      }
    }
  ];

  global.CSR_PRESETS = {
    COUNTRIES,
    TEMPLATES
  };

})(typeof window !== 'undefined' ? window : globalThis);
