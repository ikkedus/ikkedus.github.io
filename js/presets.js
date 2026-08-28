/**
 * Sjablonen en Landcodes Database voor CSR Generator (Nederlands)
 */

(function (global) {
  'use strict';

  const COUNTRIES = [
    { code: 'NL', name: 'Nederland' },
    { code: 'BE', name: 'België' },
    { code: 'DE', name: 'Duitsland' },
    { code: 'GB', name: 'Verenigd Koninkrijk' },
    { code: 'US', name: 'Verenigde Staten' },
    { code: 'FR', name: 'Frankrijk' },
    { code: 'ES', name: 'Spanje' },
    { code: 'IT', name: 'Italië' },
    { code: 'CH', name: 'Zwitserland' },
    { code: 'AT', name: 'Oostenrijk' },
    { code: 'SE', name: 'Zweden' },
    { code: 'NO', name: 'Noorwegen' },
    { code: 'DK', name: 'Denemarken' },
    { code: 'FI', name: 'Finland' },
    { code: 'IE', name: 'Ierland' },
    { code: 'PT', name: 'Portugal' },
    { code: 'PL', name: 'Polen' },
    { code: 'LU', name: 'Luxemburg' },
    { code: 'CA', name: 'Canada' },
    { code: 'AU', name: 'Australië' },
    { code: 'JP', name: 'Japan' },
    { code: 'SG', name: 'Singapore' },
    { code: 'IN', name: 'India' },
    { code: 'BR', name: 'Brazilië' },
    { code: 'ZA', name: 'Zuid-Afrika' },
    { code: 'AE', name: 'Verenigde Arabische Emiraten' },
    { code: 'CZ', name: 'Tsjechië' },
    { code: 'GR', name: 'Griekenland' },
    { code: 'HU', name: 'Hongarije' },
    { code: 'RO', name: 'Roemenië' },
    { code: 'TR', name: 'Turkije' }
  ];

  const TEMPLATES = [
    {
      id: 'web-standard',
      name: 'Standaard Web TLS (RSA 2048)',
      icon: 'globe',
      description: 'Industriestandaard SSL/TLS-certificaat voor reguliere websites en webapplicaties.',
      config: {
        keyType: 'RSA',
        keySize: 2048,
        hash: 'SHA-256',
        commonName: 'www.voorbeeld.nl'
      }
    },
    {
      id: 'web-modern-ecc',
      name: 'Modern Snel Web (ECDSA P-256)',
      icon: 'zap',
      description: 'Snelle TLS-handshake met kleinere sleutelgrootte en moderne elliptische kromme cryptografie.',
      config: {
        keyType: 'ECDSA',
        namedCurve: 'P-256',
        hash: 'SHA-256',
        commonName: 'www.api.voorbeeld.nl'
      }
    },
    {
      id: 'wildcard',
      name: 'Wildcard Certificaat (*.www.domein.nl)',
      icon: 'shield',
      description: 'Beschermt een root www-domein en alle subdomeinen met een enkel certificaatverzoek.',
      config: {
        keyType: 'RSA',
        keySize: 2048,
        hash: 'SHA-256',
        commonName: 'www.voorbeeld.nl'
      }
    },
    {
      id: 'enterprise-high',
      name: 'Onderneming Hoge Beveiliging (RSA 4096)',
      icon: 'lock',
      description: 'Maximale sleutelsterkte met SHA-512 voor strenge beveiligings- en compliance-eisen.',
      config: {
        keyType: 'RSA',
        keySize: 4096,
        hash: 'SHA-512',
        commonName: 'www.kluis.voorbeeld.nl'
      }
    }
  ];

  global.CSR_PRESETS = {
    COUNTRIES,
    TEMPLATES
  };

})(typeof window !== 'undefined' ? window : globalThis);
