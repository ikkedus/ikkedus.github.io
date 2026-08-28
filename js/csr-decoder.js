/**
 * CSR Decoder & Inspector Utility.
 * Parses PKCS#10 Certificate Requests and verifies self-signatures in-browser.
 */

(function (global) {
  'use strict';

  const ASN1 = global.ASN1;

  class CSRDecoder {
    constructor() {
      if (typeof window !== 'undefined' && window.crypto && window.crypto.subtle) {
        this.subtle = window.crypto.subtle;
      } else if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) {
        this.subtle = globalThis.crypto.subtle;
      }
    }

    /**
     * Decode a PEM or DER CSR
     */
    async decode(csrInput) {
      let derBytes;
      if (typeof csrInput === 'string') {
        const cleanPem = csrInput.trim();
        if (cleanPem.includes('BEGIN')) {
          derBytes = ASN1.fromPem(cleanPem, 'CERTIFICATE REQUEST');
        } else {
          // Assume base64
          derBytes = ASN1.base64ToBytes(cleanPem.replace(/\s+/g, ''));
        }
      } else if (csrInput instanceof Uint8Array) {
        derBytes = csrInput;
      } else {
        throw new Error('Invalid CSR input format.');
      }

      const decoder = new ASN1.ASN1Decoder(derBytes);
      const root = decoder.parse();

      if (!root || root.tag !== 0x30 || !root.children || root.children.length < 3) {
        throw new Error('Invalid ASN.1 PKCS#10 structure: Root must be a SEQUENCE of 3 elements');
      }

      const [criNode, sigAlgNode, sigBitStringNode] = root.children;

      // 1. Parse CertificationRequestInfo
      if (criNode.tag !== 0x30 || criNode.children.length < 3) {
        throw new Error('Invalid CertificationRequestInfo structure');
      }

      const [versionNode, subjectNode, spkiNode, attributesNode] = criNode.children;

      // Version
      const version = versionNode.content.length > 0 ? versionNode.content[0] : 0;

      // Subject
      const subject = this.parseSubject(subjectNode);

      // Public Key Info
      const publicKeyInfo = this.parseSPKI(spkiNode);

      // Attributes / Extensions (SAN, etc.)
      const extensions = this.parseAttributes(attributesNode);

      // Signature Algorithm
      const signatureInfo = this.parseSigAlg(sigAlgNode);

      // Signature bytes
      const signatureBytes = sigBitStringNode.content.subarray(1); // strip unused bits byte

      // Verify self-signature if WebCrypto is available
      let signatureValid = null;
      let signatureError = null;
      try {
        signatureValid = await this.verifySignature(criNode.raw, signatureBytes, spkiNode.raw, signatureInfo);
      } catch (err) {
        signatureValid = false;
        signatureError = err.message || 'Signature verification failed';
      }

      return {
        version: `v1 (${version})`,
        subject,
        publicKeyInfo,
        extensions,
        signatureInfo,
        signatureHex: ASN1.bytesToHex(signatureBytes, ':'),
        signatureValid,
        signatureError,
        rawDer: derBytes,
        criDer: criNode.raw,
        spkiDer: spkiNode.raw
      };
    }

    parseSubject(subjectNode) {
      const subject = {
        commonName: '',
        organization: '',
        organizationalUnit: '',
        country: '',
        state: '',
        locality: '',
        emailAddress: '',
        allAttributes: []
      };

      if (!subjectNode || !subjectNode.children) return subject;

      for (const rdnSet of subjectNode.children) {
        if (!rdnSet.children) continue;
        for (const rdnSeq of rdnSet.children) {
          if (!rdnSeq.children || rdnSeq.children.length < 2) continue;
          const oidNode = rdnSeq.children[0];
          const valNode = rdnSeq.children[1];
          const oidStr = ASN1.ASN1Decoder.parseOid(oidNode.content);
          const valStr = ASN1.ASN1Decoder.parseString(valNode);
          const oidMeta = ASN1.OIDS[oidStr] || { name: oidStr, short: oidStr };

          subject.allAttributes.push({
            oid: oidStr,
            name: oidMeta.name,
            short: oidMeta.short,
            value: valStr
          });

          if (oidStr === '2.5.4.3') subject.commonName = valStr;
          else if (oidStr === '2.5.4.10') subject.organization = valStr;
          else if (oidStr === '2.5.4.11') subject.organizationalUnit = valStr;
          else if (oidStr === '2.5.4.6') subject.country = valStr;
          else if (oidStr === '2.5.4.8') subject.state = valStr;
          else if (oidStr === '2.5.4.7') subject.locality = valStr;
          else if (oidStr === '1.2.840.113549.1.9.1') subject.emailAddress = valStr;
        }
      }

      return subject;
    }

    parseSPKI(spkiNode) {
      const spkiInfo = {
        algorithm: 'Unknown',
        algorithmOid: '',
        keySize: null,
        curve: null,
        details: ''
      };

      if (!spkiNode || !spkiNode.children || spkiNode.children.length < 2) return spkiInfo;

      const [algSeq, pubKeyBitString] = spkiNode.children;
      if (!algSeq.children || algSeq.children.length === 0) return spkiInfo;

      const algOid = ASN1.ASN1Decoder.parseOid(algSeq.children[0].content);
      spkiInfo.algorithmOid = algOid;

      if (algOid === '1.2.840.113549.1.1.1') {
        // RSA
        spkiInfo.algorithm = 'RSA';
        // Parse RSA Public Key inner sequence { n, e }
        try {
          const rawPub = pubKeyBitString.content.subarray(1);
          const rsaDec = new ASN1.ASN1Decoder(rawPub);
          const rsaSeq = rsaDec.parse();
          if (rsaSeq && rsaSeq.children && rsaSeq.children.length >= 2) {
            const modulus = rsaSeq.children[0].content;
            let modLen = modulus.length;
            if (modulus[0] === 0x00) modLen -= 1;
            spkiInfo.keySize = modLen * 8;
            spkiInfo.details = `${spkiInfo.keySize}-bit RSA Encryption`;
          }
        } catch (e) {
          spkiInfo.details = 'RSA Encryption';
        }
      } else if (algOid === '1.2.840.10045.2.1') {
        // ECC
        spkiInfo.algorithm = 'ECDSA';
        if (algSeq.children.length > 1) {
          const curveOid = ASN1.ASN1Decoder.parseOid(algSeq.children[1].content);
          const curveMeta = ASN1.OIDS[curveOid];
          spkiInfo.curve = curveMeta ? curveMeta.short : curveOid;
          spkiInfo.details = `Elliptic Curve (${spkiInfo.curve || curveOid})`;
        } else {
          spkiInfo.details = 'Elliptic Curve Public Key';
        }
      } else if (algOid === '1.3.101.112') {
        spkiInfo.algorithm = 'Ed25519';
        spkiInfo.details = 'Ed25519 Edwards Curve';
      }

      return spkiInfo;
    }

    parseAttributes(attributesNode) {
      const extensions = {
        san: [],
        rawAttributes: []
      };

      if (!attributesNode || !attributesNode.children) return extensions;

      for (const attrSeq of attributesNode.children) {
        if (!attrSeq.children || attrSeq.children.length < 2) continue;
        const attrOid = ASN1.ASN1Decoder.parseOid(attrSeq.children[0].content);
        const attrValuesSet = attrSeq.children[1];

        // 1.2.840.113549.1.9.14 = extensionRequest
        if (attrOid === '1.2.840.113549.1.9.14' && attrValuesSet.children) {
          for (const extSeq of attrValuesSet.children) {
            if (!extSeq.children) continue;
            for (const singleExt of extSeq.children) {
              if (!singleExt.children || singleExt.children.length < 2) continue;
              const extOid = ASN1.ASN1Decoder.parseOid(singleExt.children[0].content);
              // SAN OID = 2.5.29.17
              if (extOid === '2.5.29.17') {
                const octetNode = singleExt.children[singleExt.children.length - 1];
                if (octetNode.tag === 0x04) {
                  this.parseSanPayload(octetNode.content, extensions.san);
                }
              }
            }
          }
        }
      }

      return extensions;
    }

    parseSanPayload(sanBytes, outSanList) {
      try {
        const sanDec = new ASN1.ASN1Decoder(sanBytes);
        const sanSeq = sanDec.parse();
        if (sanSeq && sanSeq.children) {
          for (const sanItem of sanSeq.children) {
            const tagNum = sanItem.tagNumber;
            const decoder = new TextDecoder('ascii');
            if (tagNum === 2) {
              // DNS Name
              outSanList.push({ type: 'DNS', value: decoder.decode(sanItem.content) });
            } else if (tagNum === 7) {
              // IP Address
              if (sanItem.content.length === 4) {
                outSanList.push({ type: 'IP', value: Array.from(sanItem.content).join('.') });
              } else if (sanItem.content.length === 16) {
                const hexArr = [];
                for (let i = 0; i < 16; i += 2) {
                  hexArr.push(((sanItem.content[i] << 8) | sanItem.content[i + 1]).toString(16));
                }
                outSanList.push({ type: 'IP', value: hexArr.join(':') });
              }
            } else if (tagNum === 1) {
              // Email / rfc822
              outSanList.push({ type: 'Email', value: decoder.decode(sanItem.content) });
            } else if (tagNum === 6) {
              // URI
              outSanList.push({ type: 'URI', value: decoder.decode(sanItem.content) });
            }
          }
        }
      } catch (e) {
        console.warn('Failed parsing SAN extension payload', e);
      }
    }

    parseSigAlg(sigAlgNode) {
      const info = {
        name: 'Unknown',
        oid: '',
        hash: 'SHA-256'
      };

      if (!sigAlgNode || !sigAlgNode.children || sigAlgNode.children.length === 0) return info;

      const oidStr = ASN1.ASN1Decoder.parseOid(sigAlgNode.children[0].content);
      info.oid = oidStr;

      const meta = ASN1.OIDS[oidStr];
      if (meta) {
        info.name = meta.name;
        if (meta.short.includes('SHA256')) info.hash = 'SHA-256';
        else if (meta.short.includes('SHA384')) info.hash = 'SHA-384';
        else if (meta.short.includes('SHA512')) info.hash = 'SHA-512';
        else if (meta.short.includes('SHA1')) info.hash = 'SHA-1';
      }

      return info;
    }

    async verifySignature(criDerBytes, sigBytes, spkiDerBytes, sigInfo) {
      if (!this.subtle) return null;

      let keyAlg;
      let verifyAlg;

      if (sigInfo.oid.startsWith('1.2.840.113549.1.1')) {
        // RSA
        keyAlg = {
          name: 'RSASSA-PKCS1-v1_5',
          hash: sigInfo.hash
        };
        verifyAlg = { name: 'RSASSA-PKCS1-v1_5' };
      } else if (sigInfo.oid.startsWith('1.2.840.10045.4')) {
        // ECDSA
        keyAlg = {
          name: 'ECDSA',
          namedCurve: 'P-256' // WebCrypto will detect curve from SPKI
        };
        verifyAlg = { name: 'ECDSA', hash: sigInfo.hash };

        // ECDSA signature in PKCS#10 is DER SEQUENCE { r INTEGER, s INTEGER }
        // WebCrypto subtle.verify expects raw IEEE P1363 (r || s)
        try {
          const dec = new ASN1.ASN1Decoder(sigBytes);
          const sigSeq = dec.parse();
          if (sigSeq && sigSeq.children && sigSeq.children.length === 2) {
            const rBytes = sigSeq.children[0].content;
            const sBytes = sigSeq.children[1].content;
            // Pad or strip leading zeros to curve half-length (usually 32 for P-256, 48 for P-384, 66 for P-521)
            const targetLen = Math.max(32, Math.max(rBytes.length, sBytes.length));
            const rawP1363 = new Uint8Array(targetLen * 2);

            const rNorm = rBytes[0] === 0x00 && rBytes.length > targetLen ? rBytes.subarray(1) : rBytes;
            const sNorm = sBytes[0] === 0x00 && sBytes.length > targetLen ? sBytes.subarray(1) : sBytes;

            rawP1363.set(rNorm, targetLen - rNorm.length);
            rawP1363.set(sNorm, targetLen * 2 - sNorm.length);
            sigBytes = rawP1363;
          }
        } catch (e) {
          console.warn('Could not convert ECDSA signature to IEEE P1363', e);
        }
      } else if (sigInfo.oid === '1.3.101.112') {
        keyAlg = { name: 'Ed25519' };
        verifyAlg = { name: 'Ed25519' };
      } else {
        return null; // Algorithm verification not directly supported in this browser
      }

      const publicKey = await this.subtle.importKey(
        'spki',
        spkiDerBytes,
        keyAlg,
        false,
        ['verify']
      );

      const isValid = await this.subtle.verify(
        verifyAlg,
        publicKey,
        sigBytes,
        criDerBytes
      );

      return isValid;
    }
  }

  global.CSRDecoder = CSRDecoder;

})(typeof window !== 'undefined' ? window : globalThis);
