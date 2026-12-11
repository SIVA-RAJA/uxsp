/**
 * Base64 Utilities
 */

export function encodeBase64(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function decodeBase64(base64: string): Uint8Array {
  const binaryString = atob(base64);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}

export function encodeUTF8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function decodeUTF8(buffer: ArrayBuffer | Uint8Array): string {
  return new TextDecoder().decode(buffer);
}

export function encodeHex(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = new Uint8Array(buffer);
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

export function decodeHex(hex: string): Uint8Array {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

/**
 * Bind binary fields with 32-bit big-endian length prefixes (matching Python bind_fields).
 */
export function bindFields(...fields: Uint8Array[]): Uint8Array {
  let totalLen = 0;
  for (const f of fields) totalLen += 4 + f.length;
  const result = new Uint8Array(totalLen);
  let offset = 0;
  for (const f of fields) {
    new DataView(result.buffer).setUint32(offset, f.length, false); // big-endian
    result.set(f, offset + 4);
    offset += 4 + f.length;
  }
  return result;
}

