/**
 * Cryptographic Engine for CSR & Private Key Generation using Web Crypto API.
 * 100% Client-Side, Zero Server Interaction.
 */

(function (global) {
  'use strict';

  const ASN1 = global.ASN1;

  // Signature Algorithm OIDs & Parameters
  const SIG_ALGS = {
    'RSA-SHA256': {
      oid: '1.2.840.113549.1.1.11',
      name: 'RSASSA-PKCS1-v1_5',
      hash: 'SHA-256',
      params: ASN1.nullValue()
    },
    'RSA-SHA384': {
      oid: '1.2.840.113549.1.1.12',
      name: 'RSASSA-PKCS1-v1_5',
      hash: 'SHA-384',
      params: ASN1.nullValue()
    },
    'RSA-SHA512': {
      oid: '1.2.840.113549.1.1.13',
      name: 'RSASSA-PKCS1-v1_5',
      hash: 'SHA-512',
      params: ASN1.nullValue()
    },
    'ECDSA-SHA256': {
      oid: '1.2.840.10045.4.3.2',
      name: 'ECDSA',
      hash: 'SHA-256'
    },
    'ECDSA-SHA384': {
      oid: '1.2.840.10045.4.3.3',
      name: 'ECDSA',
      hash: 'SHA-384'
    },
    'ECDSA-SHA512': {
      oid: '1.2.840.10045.4.3.4',
      name: 'ECDSA',
      hash: 'SHA-512'
    },
    'Ed25519': {
      oid: '1.3.101.112',
      name: 'Ed25519'
    }
  };

  /**
   * Helper to parse IPv4 or IPv6 string into raw bytes for SAN IP tag [7]
   */
  function ipToBytes(ip) {
    ip = ip.trim();
    if (ip.includes('.')) {
      // IPv4
      const parts = ip.split('.');
      if (parts.length !== 4) return null;
      const bytes = new Uint8Array(4);
      for (let i = 0; i < 4; i++) {
        const num = parseInt(parts[i], 10);
        if (isNaN(num) || num < 0 || num > 255) return null;
        bytes[i] = num;
      }
      return bytes;
    } else if (ip.includes(':')) {
      // IPv6
      const parts = ip.split('::');
      let head = parts[0] ? parts[0].split(':') : [];
      let tail = parts.length > 1 && parts[1] ? parts[1].split(':') : [];
      const totalParts = 8;
      const missing = totalParts - (head.length + tail.length);
      const full = [];
      head.forEach(p => full.push(p));
      for (let i = 0; i < missing; i++) full.push('0');
      tail.forEach(p => full.push(p));

      const bytes = new Uint8Array(16);
      for (let i = 0; i < 8; i++) {
        const val = parseInt(full[i] || '0', 16);
        bytes[i * 2] = (val >> 8) & 0xff;
        bytes[i * 2 + 1] = val & 0xff;
      }
      return bytes;
    }
    return null;
  }

  /**
   * Convert WebCrypto ECDSA raw IEEE P1363 (r || s) signature to ASN.1 DER ECDSA-Sig-Value
   */
  function rawEcdsaToDerSignature(rawSigBytes, curve) {
    const halfLen = rawSigBytes.length / 2;
    const r = rawSigBytes.subarray(0, halfLen);
    const s = rawSigBytes.subarray(halfLen);

    return ASN1.sequence([
      ASN1.integer(r),
      ASN1.integer(s)
    ]);
  }

  /**
   * Extract PKCS#1 RSA Private Key DER from PKCS#8 Private Key DER
   */
  function extractPkcs1FromPkcs8(pkcs8Der) {
    try {
      const decoder = new ASN1.ASN1Decoder(pkcs8Der);
      const root = decoder.parse();
      // PKCS#8 format: SEQUENCE { version, privateKeyAlgorithm, privateKey (OCTET STRING) }
      if (root && root.children && root.children.length >= 3) {
        const privateKeyOctet = root.children[2];
        if (privateKeyOctet.tag === 0x04) {
          return privateKeyOctet.content;
        }
      }
    } catch (e) {
      console.warn('Could not parse PKCS#1 from PKCS#8', e);
    }
    return null;
  }

  /**
   * Main CSR & Key Generator Class
   */
  class CryptoEngine {
    constructor() {
      if (typeof window !== 'undefined' && window.crypto && window.crypto.subtle) {
        this.subtle = window.crypto.subtle;
      } else if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
        this.subtle = globalThis.crypto.subtle;
      } else {
        throw new Error('Web Crypto API (crypto.subtle) is not available in this environment. HTTPS or localhost required.');
      }
    }

    /**
     * Generate keypair based on user options
     */
    async generateKeyPair(options) {
      const keyType = options.keyType || 'RSA'; // 'RSA' | 'ECDSA' | 'Ed25519'
      const keySize = parseInt(options.keySize, 10) || 2048; // 2048, 3072, 4096
      const namedCurve = options.namedCurve || 'P-256'; // 'P-256', 'P-384', 'P-521'
      const hash = options.hash || 'SHA-256';

      let algorithm;
      let keyUsages = ['sign', 'verify'];

      if (keyType === 'RSA') {
        algorithm = {
          name: 'RSASSA-PKCS1-v1_5',
          modulusLength: keySize,
          publicExponent: new Uint8Array([0x01, 0x00, 0x01]), // 65537
          hash: hash
        };
      } else if (keyType === 'ECDSA') {
        algorithm = {
          name: 'ECDSA',
          namedCurve: namedCurve
        };
      } else if (keyType === 'Ed25519') {
        algorithm = {
          name: 'Ed25519'
        };
      } else {
        throw new Error(`Unsupported key algorithm: ${keyType}`);
      }

      const keyPair = await this.subtle.generateKey(
        algorithm,
        true, // extractable
        keyUsages
      );

      return {
        keyPair,
        keyType,
        keySize,
        namedCurve,
        hash
      };
    }

    /**
     * Build Subject RDNs Sequence DER
     */
    buildSubjectDer(subject) {
      const rdnSets = [];

      // Country (C) - 2.5.4.6 (PrintableString)
      if (subject.country) {
        const cVal = subject.country.trim().toUpperCase().substring(0, 2);
        rdnSets.push(ASN1.set([
          ASN1.sequence([ASN1.oid('2.5.4.6'), ASN1.printableString(cVal)])
        ]));
      }

      // State / Province (ST) - 2.5.4.8 (UTF8String)
      if (subject.state) {
        rdnSets.push(ASN1.set([
          ASN1.sequence([ASN1.oid('2.5.4.8'), ASN1.utf8String(subject.state.trim())])
        ]));
      }

      // Locality / City (L) - 2.5.4.7 (UTF8String)
      if (subject.locality) {
        rdnSets.push(ASN1.set([
          ASN1.sequence([ASN1.oid('2.5.4.7'), ASN1.utf8String(subject.locality.trim())])
        ]));
      }

      // Organization (O) - 2.5.4.10 (UTF8String)
      if (subject.organization) {
        rdnSets.push(ASN1.set([
          ASN1.sequence([ASN1.oid('2.5.4.10'), ASN1.utf8String(subject.organization.trim())])
        ]));
      }

      // Organizational Unit (OU) - 2.5.4.11 (UTF8String)
      if (subject.organizationalUnit) {
        rdnSets.push(ASN1.set([
          ASN1.sequence([ASN1.oid('2.5.4.11'), ASN1.utf8String(subject.organizationalUnit.trim())])
        ]));
      }

      // Common Name (CN) - 2.5.4.3 (UTF8String)
      if (subject.commonName) {
        rdnSets.push(ASN1.set([
          ASN1.sequence([ASN1.oid('2.5.4.3'), ASN1.utf8String(subject.commonName.trim())])
        ]));
      }

      // Email Address - 1.2.840.113549.1.9.1 (IA5String)
      if (subject.emailAddress) {
        rdnSets.push(ASN1.set([
          ASN1.sequence([ASN1.oid('1.2.840.113549.1.9.1'), ASN1.ia5String(subject.emailAddress.trim())])
        ]));
      }

      return ASN1.sequence(rdnSets);
    }

    /**
     * Build Subject Alternative Names (SAN) extension DER
     */
    buildSanExtensionDer(sanList) {
      if (!sanList || sanList.length === 0) return null;

      const sanEntries = [];
      const encoder = new TextEncoder();

      for (const item of sanList) {
        let type = typeof item === 'string' ? 'dns' : (item.type || 'dns').toLowerCase();
        let value = typeof item === 'string' ? item.trim() : (item.value || '').trim();
        if (!value) continue;

        if (type === 'dns') {
          // GeneralName tag [2] Context-Specific Implicit IA5String
          const valBytes = encoder.encode(value);
          sanEntries.push(ASN1.contextTagged(2, [valBytes], false));
        } else if (type === 'ip') {
          // GeneralName tag [7] Context-Specific Implicit OCTET STRING
          const ipBytes = ipToBytes(value);
          if (ipBytes) {
            sanEntries.push(ASN1.contextTagged(7, [ipBytes], false));
          }
        } else if (type === 'email' || type === 'rfc822') {
          // GeneralName tag [1] Context-Specific Implicit IA5String
          const valBytes = encoder.encode(value);
          sanEntries.push(ASN1.contextTagged(1, [valBytes], false));
        } else if (type === 'uri') {
          // GeneralName tag [6] Context-Specific Implicit IA5String
          const valBytes = encoder.encode(value);
          sanEntries.push(ASN1.contextTagged(6, [valBytes], false));
        }
      }

      if (sanEntries.length === 0) return null;

      const sanSeq = ASN1.sequence(sanEntries);
      // SAN Extension: SEQUENCE { extnID OID(2.5.29.17), extnValue OCTET STRING(sanSeq) }
      const sanExt = ASN1.sequence([
        ASN1.oid('2.5.29.17'),
        ASN1.octetString(sanSeq)
      ]);

      return sanExt;
    }

    /**
     * Build full PKCS#10 Attributes DER (including ExtensionRequest for SAN)
     */
    buildAttributesDer(sanExtension) {
      if (!sanExtension) {
        // Empty attributes: [0] IMPLICIT empty
        return ASN1.contextTagged(0, [], true);
      }

      // extensionRequest OID = 1.2.840.113549.1.9.14
      // Attribute ::= SEQUENCE { type OID, values SET OF Extension }
      const extRequestAttr = ASN1.sequence([
        ASN1.oid('1.2.840.113549.1.9.14'),
        ASN1.set([ASN1.sequence([sanExtension])])
      ]);

      return ASN1.contextTagged(0, [extRequestAttr], true);
    }

    /**
     * Generate full CSR and return PEMs + metadata
     */
    async createCSR(params) {
      const startTime = performance.now();

      // 1. Generate Key Pair
      const keyGenResult = await this.generateKeyPair({
        keyType: params.keyType || 'RSA',
        keySize: params.keySize || 2048,
        namedCurve: params.namedCurve || 'P-256',
        hash: params.hash || 'SHA-256'
      });

      const { keyPair, keyType, keySize, namedCurve, hash } = keyGenResult;

      // 2. Export Subject Public Key Info (SPKI)
      const spkiDer = new Uint8Array(await this.subtle.exportKey('spki', keyPair.publicKey));

      // 3. Build Subject DER
      const subjectDer = this.buildSubjectDer(params.subject || {});

      // 4. Build SAN Extension & Attributes DER
      const sanExt = this.buildSanExtensionDer(params.san || []);
      const attributesDer = this.buildAttributesDer(sanExt);

      // 5. Build CertificationRequestInfo DER
      // CertificationRequestInfo ::= SEQUENCE { version INTEGER(0), subject Name, subjectPKInfo SPKI, attributes [0] }
      const criDer = ASN1.sequence([
        ASN1.integer(0),
        subjectDer,
        spkiDer,
        attributesDer
      ]);

      // 6. Sign CertificationRequestInfo
      let rawSignature;
      let sigAlgKey;
      let sigAlgDer;
      let signatureDerBytes;

      if (keyType === 'RSA') {
        sigAlgKey = `RSA-${hash}`;
        const sigSpec = SIG_ALGS[sigAlgKey] || SIG_ALGS['RSA-SHA256'];
        sigAlgDer = ASN1.sequence([
          ASN1.oid(sigSpec.oid),
          sigSpec.params
        ]);
        rawSignature = new Uint8Array(await this.subtle.sign(
          { name: 'RSASSA-PKCS1-v1_5' },
          keyPair.privateKey,
          criDer
        ));
        signatureDerBytes = rawSignature;
      } else if (keyType === 'ECDSA') {
        sigAlgKey = `ECDSA-${hash}`;
        const sigSpec = SIG_ALGS[sigAlgKey] || SIG_ALGS['ECDSA-SHA256'];
        sigAlgDer = ASN1.sequence([
          ASN1.oid(sigSpec.oid)
        ]);
        rawSignature = new Uint8Array(await this.subtle.sign(
          { name: 'ECDSA', hash: hash },
          keyPair.privateKey,
          criDer
        ));
        signatureDerBytes = rawEcdsaToDerSignature(rawSignature, namedCurve);
      } else if (keyType === 'Ed25519') {
        sigAlgDer = ASN1.sequence([
          ASN1.oid(SIG_ALGS['Ed25519'].oid)
        ]);
        rawSignature = new Uint8Array(await this.subtle.sign(
          { name: 'Ed25519' },
          keyPair.privateKey,
          criDer
        ));
        signatureDerBytes = rawSignature;
      }

      // 7. Assemble CertificationRequest SEQUENCE
      // CertificationRequest ::= SEQUENCE { certificationRequestInfo, signatureAlgorithm, signature BIT STRING }
      const csrDer = ASN1.sequence([
        criDer,
        sigAlgDer,
        ASN1.bitString(signatureDerBytes)
      ]);

      // 8. Export Private Key to PKCS#8 PEM
      const pkcs8Der = new Uint8Array(await this.subtle.exportKey('pkcs8', keyPair.privateKey));
      const privateKeyPem = ASN1.toPem(pkcs8Der, 'PRIVATE KEY');

      // 9. Traditional PKCS#1 RSA PEM if applicable
      let rsaPrivateKeyPem = null;
      if (keyType === 'RSA') {
        const pkcs1Der = extractPkcs1FromPkcs8(pkcs8Der);
        if (pkcs1Der) {
          rsaPrivateKeyPem = ASN1.toPem(pkcs1Der, 'RSA PRIVATE KEY');
        }
      }

      // 10. SPKI Public Key PEM
      const publicKeyPem = ASN1.toPem(spkiDer, 'PUBLIC KEY');

      // 11. CSR PEM
      const csrPem = ASN1.toPem(csrDer, 'CERTIFICATE REQUEST');

      const durationMs = Math.round(performance.now() - startTime);

      // Metadata summary
      const metadata = {
        commonName: params.subject?.commonName || 'unnamed',
        organization: params.subject?.organization || '',
        country: params.subject?.country || '',
        keyType,
        keyDetails: keyType === 'RSA' ? `${keySize}-bit RSA` : (keyType === 'ECDSA' ? `ECDSA (${namedCurve})` : 'Ed25519'),
        hashAlgorithm: hash,
        sans: params.san || [],
        createdAt: new Date().toISOString(),
        generationTimeMs: durationMs
      };

      return {
        csrPem,
        csrDer,
        privateKeyPem,
        rsaPrivateKeyPem,
        publicKeyPem,
        pkcs8Der,
        spkiDer,
        metadata
      };
    }
  }

  // Export to global scope
  global.CryptoEngine = CryptoEngine;

})(typeof window !== 'undefined' ? window : globalThis);
