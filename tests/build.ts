/** Builds small extension packages in memory, including properly signed CRX3 files. */
import { strToU8, zipSync } from "fflate";
import { idFromBytes, sha256 } from "../src/engine/crx";

type Bytes = Uint8Array<ArrayBuffer>;

export const zip = (files: Record<string, string | Uint8Array | object>): Bytes =>
  zipSync(
    Object.fromEntries(
      Object.entries(files).map(([path, value]) => [
        path,
        value instanceof Uint8Array ? value : strToU8(typeof value === "string" ? value : JSON.stringify(value, null, 2)),
      ]),
    ),
  ) as Bytes;

export const blob = (b: Bytes) => new Blob([b]);
export const source = (files: Record<string, string | Uint8Array | object>, name = "test.zip") => ({ kind: "file" as const, name, blob: blob(zip(files)) });

const concat = (...parts: Uint8Array[]): Bytes => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
};
const u32 = (n: number) => new Uint8Array([n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255]);
const varint = (n: number) => {
  const out: number[] = [];
  while (n > 127) {
    out.push((n & 127) | 128);
    n = Math.floor(n / 128);
  }
  return new Uint8Array([...out, n]);
};
const field = (n: number, value: Uint8Array) => concat(varint(n * 8 + 2), varint(value.length), value);

/** Raw r||s to ASN.1 DER, the reverse of what the verifier does. */
function toDer(raw: Uint8Array): Uint8Array {
  const integer = (b: Uint8Array) => {
    let v = b;
    while (v.length > 1 && v[0] === 0) v = v.subarray(1);
    if (v[0]! & 0x80) v = concat(new Uint8Array([0]), v);
    return concat(new Uint8Array([2, v.length]), v);
  };
  const body = concat(integer(raw.subarray(0, 32)), integer(raw.subarray(32)));
  return concat(new Uint8Array([0x30, body.length]), body);
}

export async function crx(archive: Bytes): Promise<{ bytes: Bytes; id: string }> {
  const rsa = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  const ec = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const rsaPublic = new Uint8Array(await crypto.subtle.exportKey("spki", rsa.publicKey));
  const ecPublic = new Uint8Array(await crypto.subtle.exportKey("spki", ec.publicKey));
  const rawId = (await sha256(rsaPublic)).subarray(0, 16);
  const signedHeader = field(1, rawId);
  const payload = concat(strToU8("CRX3 SignedData\0"), u32(signedHeader.length), signedHeader, archive);
  const rsaSignature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", rsa.privateKey, payload));
  const ecSignature = toDer(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, ec.privateKey, payload)));
  const header = concat(field(2, concat(field(1, rsaPublic), field(2, rsaSignature))), field(3, concat(field(1, ecPublic), field(2, ecSignature))), field(10000, signedHeader));
  return { bytes: concat(strToU8("Cr24"), u32(3), u32(header.length), header, archive), id: idFromBytes(rawId) };
}
