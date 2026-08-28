/**
 * ASN.1 DER Encoder & Decoder for Browser & Node environments.
 * Compliant with ITU-T X.690 / RFC 5280 / RFC 2986.
 */

(function (global) {
  'use strict';

  // Common OIDs dictionary
  const OIDS = {
    // Subject RDNs
    '2.5.4.3': { name: 'commonName', short: 'CN' },
    '2.5.4.6': { name: 'countryName', short: 'C' },
    '2.5.4.7': { name: 'localityName', short: 'L' },
    '2.5.4.8': { name: 'stateOrProvinceName', short: 'ST' },
    '2.5.4.10': { name: 'organizationName', short: 'O' },
    '2.5.4.11': { name: 'organizationalUnitName', short: 'OU' },
    '1.2.840.113549.1.9.1': { name: 'emailAddress', short: 'emailAddress' },
    '2.5.4.9': { name: 'streetAddress', short: 'STREET' },
    '2.5.4.17': { name: 'postalCode', short: 'postalCode' },
    '2.5.4.5': { name: 'serialNumber', short: 'serialNumber' },
    '0.9.2342.19200300.100.1.25': { name: 'domainComponent', short: 'DC' },

    // Extensions & Attributes
    '1.2.840.113549.1.9.14': { name: 'extensionRequest', short: 'extReq' },
    '2.5.29.17': { name: 'subjectAltName', short: 'SAN' },
    '2.5.29.15': { name: 'keyUsage', short: 'keyUsage' },
    '2.5.29.37': { name: 'extKeyUsage', short: 'extKeyUsage' },
    '2.5.29.19': { name: 'basicConstraints', short: 'basicConstraints' },

    // Public Key Algorithms
    '1.2.840.113549.1.1.1': { name: 'rsaEncryption', short: 'RSA' },
    '1.2.840.10045.2.1': { name: 'id-ecPublicKey', short: 'ECC' },
    '1.3.101.112': { name: 'Ed25519', short: 'Ed25519' },

    // Elliptic Curves
    '1.2.840.10045.3.1.7': { name: 'prime256v1 (NIST P-256 / secp256r1)', short: 'P-256' },
    '1.3.132.0.34': { name: 'secp384r1 (NIST P-384)', short: 'P-384' },
    '1.3.132.0.35': { name: 'secp521r1 (NIST P-521)', short: 'P-521' },

    // Signature Algorithms
    '1.2.840.113549.1.1.4': { name: 'md5WithRSAEncryption', short: 'MD5-RSA' },
    '1.2.840.113549.1.1.5': { name: 'sha1WithRSAEncryption', short: 'SHA1-RSA' },
    '1.2.840.113549.1.1.11': { name: 'sha256WithRSAEncryption', short: 'SHA256-RSA' },
    '1.2.840.113549.1.1.12': { name: 'sha384WithRSAEncryption', short: 'SHA384-RSA' },
    '1.2.840.113549.1.1.13': { name: 'sha512WithRSAEncryption', short: 'SHA512-RSA' },
    '1.2.840.10045.4.1': { name: 'ecdsa-with-SHA1', short: 'ECDSA-SHA1' },
    '1.2.840.10045.4.3.2': { name: 'ecdsa-with-SHA256', short: 'ECDSA-SHA256' },
    '1.2.840.10045.4.3.3': { name: 'ecdsa-with-SHA384', short: 'ECDSA-SHA384' },
    '1.2.840.10045.4.3.4': { name: 'ecdsa-with-SHA512', short: 'ECDSA-SHA512' }
  };

  /** Helper: Concat Uint8Arrays */
  function concatUint8Arrays(arrays) {
    const totalLength = arrays.reduce((acc, a) => acc + (a ? a.length : 0), 0);
    const result = new Uint8Array(totalLength);
    let offset = 0;
    for (const a of arrays) {
      if (a && a.length > 0) {
        result.set(a, offset);
        offset += a.length;
      }
    }
    return result;
  }

  /** Encode length in DER format */
  function encodeLength(len) {
    if (len < 128) {
      return new Uint8Array([len]);
    }
    const octets = [];
    let temp = len;
    while (temp > 0) {
      octets.unshift(temp & 0xff);
      temp >>= 8;
    }
    return new Uint8Array([0x80 | octets.length, ...octets]);
  }

  /** DER Sequence (0x30) */
  function sequence(contents) {
    const inner = concatUint8Arrays(contents);
    const len = encodeLength(inner.length);
    return concatUint8Arrays([new Uint8Array([0x30]), len, inner]);
  }

  /** DER Set (0x31) */
  function set(contents) {
    const inner = concatUint8Arrays(contents);
    const len = encodeLength(inner.length);
    return concatUint8Arrays([new Uint8Array([0x31]), len, inner]);
  }

  /** DER Integer (0x02) */
  function integer(numOrBytes) {
    let bytes;
    if (typeof numOrBytes === 'number') {
      if (numOrBytes === 0) return new Uint8Array([0x02, 0x01, 0x00]);
      const hex = numOrBytes.toString(16);
      const hexPadded = hex.length % 2 !== 0 ? '0' + hex : hex;
      bytes = hexToBytes(hexPadded);
    } else if (numOrBytes instanceof Uint8Array) {
      // Strip leading zeros if not needed
      let i = 0;
      while (i < numOrBytes.length - 1 && numOrBytes[i] === 0) i++;
      bytes = numOrBytes.subarray(i);
    } else {
      bytes = new Uint8Array([0x00]);
    }

    // If high bit is set, add 0x00 prefix to maintain positive sign
    if (bytes[0] & 0x80) {
      const padded = new Uint8Array(bytes.length + 1);
      padded[0] = 0x00;
      padded.set(bytes, 1);
      bytes = padded;
    }

    const len = encodeLength(bytes.length);
    return concatUint8Arrays([new Uint8Array([0x02]), len, bytes]);
  }

  /** DER BitString (0x03) */
  function bitString(bytes, unusedBits = 0) {
    const len = encodeLength(bytes.length + 1);
    return concatUint8Arrays([new Uint8Array([0x03]), len, new Uint8Array([unusedBits]), bytes]);
  }

  /** DER OctetString (0x04) */
  function octetString(bytes) {
    const len = encodeLength(bytes.length);
    return concatUint8Arrays([new Uint8Array([0x04]), len, bytes]);
  }

  /** DER Null (0x05) */
  function nullValue() {
    return new Uint8Array([0x05, 0x00]);
  }

  /** DER Object Identifier (0x06) */
  function oid(oidStr) {
    const parts = oidStr.split('.').map(Number);
    if (parts.length < 2) throw new Error(`Invalid OID: ${oidStr}`);
    const bytes = [parts[0] * 40 + parts[1]];
    for (let i = 2; i < parts.length; i++) {
      let val = parts[i];
      const octets = [];
      octets.push(val & 0x7f);
      val >>= 7;
      while (val > 0) {
        octets.push((val & 0x7f) | 0x80);
        val >>= 7;
      }
      octets.reverse();
      bytes.push(...octets);
    }
    const oidBytes = new Uint8Array(bytes);
    const len = encodeLength(oidBytes.length);
    return concatUint8Arrays([new Uint8Array([0x06]), len, oidBytes]);
  }

  /** DER UTF8String (0x0C) */
  function utf8String(str) {
    const encoder = new TextEncoder();
    const bytes = encoder.encode(str);
    const len = encodeLength(bytes.length);
    return concatUint8Arrays([new Uint8Array([0x0c]), len, bytes]);
  }

  /** DER PrintableString (0x13) */
  function printableString(str) {
    const bytes = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) {
      bytes[i] = str.charCodeAt(i);
    }
    const len = encodeLength(bytes.length);
    return concatUint8Arrays([new Uint8Array([0x13]), len, bytes]);
  }

  /** DER IA5String (0x16) */
  function ia5String(str) {
    const bytes = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) {
      bytes[i] = str.charCodeAt(i);
    }
    const len = encodeLength(bytes.length);
    return concatUint8Arrays([new Uint8Array([0x16]), len, bytes]);
  }

  /** DER Context-Tagged item [tagNum] */
  function contextTagged(tagNum, contents, constructed = true) {
    const tagByte = (constructed ? 0xa0 : 0x80) | tagNum;
    const inner = concatUint8Arrays(contents);
    const len = encodeLength(inner.length);
    return concatUint8Arrays([new Uint8Array([tagByte]), len, inner]);
  }

  /** Base64 helpers */
  function bytesToBase64(bytes) {
    let binary = '';
    const len = bytes.byteLength;
    const chunk = 8192;
    for (let i = 0; i < len; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + chunk, len)));
    }
    return btoa(binary);
  }

  function base64ToBytes(base64) {
    const clean = base64.replace(/[^A-Za-z0-9+/=]/g, '');
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function hexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
    }
    return bytes;
  }

  function bytesToHex(bytes, delimiter = ':') {
    const hex = [];
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i].toString(16).padStart(2, '0');
      hex.push(b);
    }
    return delimiter ? hex.join(delimiter) : hex.join('');
  }

  /** PEM Formatting */
  function toPem(bytes, header) {
    const b64 = bytesToBase64(bytes);
    const lines = b64.match(/.{1,64}/g) || [];
    return `-----BEGIN ${header}-----\n${lines.join('\n')}\n-----END ${header}-----\n`;
  }

  function fromPem(pem, header) {
    const regex = new RegExp(`-----BEGIN (?:${header || '[^\\-]+'})-----\\r?\\n([\\s\\S]+?)\\r?\\n-----END (?:${header || '[^\\-]+'})-----`);
    const match = pem.match(regex);
    if (!match) {
      throw new Error(`Failed to parse PEM with header ${header || 'ANY'}`);
    }
    return base64ToBytes(match[1]);
  }

  /**
   * Simple ASN.1 DER Parser for decoding CSRs / Certs
   */
  class ASN1Decoder {
    constructor(data) {
      this.data = data instanceof Uint8Array ? data : base64ToBytes(data);
      this.offset = 0;
    }

    parse() {
      this.offset = 0;
      return this.parseNode();
    }

    parseNode() {
      if (this.offset >= this.data.length) return null;
      const start = this.offset;
      const tag = this.data[this.offset++];
      const constructed = (tag & 0x20) === 0x20;
      const tagClass = tag >> 6; // 0=Universal, 1=Application, 2=Context-specific, 3=Private
      const tagNumber = tag & 0x1f;

      // Parse length
      let length = this.data[this.offset++];
      if (length & 0x80) {
        const numBytes = length & 0x7f;
        length = 0;
        for (let i = 0; i < numBytes; i++) {
          length = (length << 8) | this.data[this.offset++];
        }
      }

      const contentStart = this.offset;
      const contentEnd = contentStart + length;
      if (contentEnd > this.data.length) {
        throw new Error(`Invalid DER length at offset ${start}: requires ${length} bytes, have ${this.data.length - contentStart}`);
      }

      const raw = this.data.subarray(start, contentEnd);
      const content = this.data.subarray(contentStart, contentEnd);
      this.offset = contentEnd;

      const node = {
        tag,
        tagClass,
        tagNumber,
        constructed,
        start,
        length,
        raw,
        content,
        children: []
      };

      if (constructed) {
        const childDecoder = new ASN1Decoder(content);
        while (childDecoder.offset < content.length) {
          const child = childDecoder.parseNode();
          if (child) node.children.push(child);
        }
      }

      return node;
    }

    static parseOid(bytes) {
      if (!bytes || bytes.length === 0) return '';
      const first = bytes[0];
      const parts = [Math.floor(first / 40), first % 40];
      let val = 0;
      for (let i = 1; i < bytes.length; i++) {
        const b = bytes[i];
        val = (val << 7) | (b & 0x7f);
        if ((b & 0x80) === 0) {
          parts.push(val);
          val = 0;
        }
      }
      return parts.join('.');
    }

    static parseString(node) {
      if (!node || !node.content) return '';
      const decoder = new TextDecoder('utf-8');
      return decoder.decode(node.content);
    }
  }

  // Export to global scope
  global.ASN1 = {
    sequence,
    set,
    integer,
    bitString,
    octetString,
    nullValue,
    oid,
    utf8String,
    printableString,
    ia5String,
    contextTagged,
    concatUint8Arrays,
    encodeLength,
    bytesToBase64,
    base64ToBytes,
    hexToBytes,
    bytesToHex,
    toPem,
    fromPem,
    OIDS,
    ASN1Decoder
  };

})(typeof window !== 'undefined' ? window : globalThis);
