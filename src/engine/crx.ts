/**
 * CRX container parsing and signature checks.
 *
 * A CRX3 file is "Cr24", a version, a protobuf header, then an ordinary ZIP. The header holds one or more proofs, each
 * a public key and a signature over the signed header data plus the ZIP. The extension ID is the first 16 bytes of the
 * SHA-256 of the developer's public key, so a package that verifies is provably the package for that ID, however it
 * was downloaded. Layout: chromium/src/components/crx_file/crx3.proto and crx_verifier.cc.
 */
import type { Signature } from "./types";

type Bytes = Uint8Array<ArrayBuffer>;

/** SHA-256 of the store signing keys (DER SPKI). Google's is the constant compiled into Chromium. */
const STORE_KEYS: Record<string, NonNullable<Signature["signedBy"]>> = {
  "61f7f2a6bfcf74cd0bc1fe2497cc9b04254c658f79f2145392867ea8366367cf": "Chrome Web Store",
  "675bd8eddd385020177ccfeda25103895799fe41eca5c94e61dc13df359da1dc": "Microsoft Edge Add-ons",
};

interface Proof {
  algorithm: "rsa" | "ecdsa";
  publicKey: Bytes;
  signature: Bytes;
}

export interface CrxContainer {
  version: 2 | 3;
  archive: Bytes;
  proofs: Proof[];
  signedHeader: Bytes | null;
  /** ID the header claims, before any signature is checked. */
  claimedId: string | null;
  /** CRX2 only. */
  oldKey?: Bytes;
}

export class PackageError extends Error {}

export const isCrx = (b: Uint8Array) => b.length > 16 && b[0] === 0x43 && b[1] === 0x72 && b[2] === 0x32 && b[3] === 0x34;

export const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export const sha256 = async (b: Bytes): Promise<Bytes> => new Uint8Array(await crypto.subtle.digest("SHA-256", b));

/** Extension IDs are hex with the digits 0-f shifted to a-p. */
export const idFromBytes = (b: Uint8Array) =>
  Array.from(b.subarray(0, 16), (x) => String.fromCharCode(97 + (x >> 4), 97 + (x & 15))).join("");

/** Reads length-delimited protobuf fields, which is all the CRX3 header uses. */
function readFields(b: Bytes): { field: number; value: Bytes }[] {
  const out: { field: number; value: Bytes }[] = [];
  let i = 0;
  const varint = () => {
    let result = 0;
    for (let shift = 0; shift < 35; shift += 7) {
      const c = b[i++];
      if (c === undefined) throw new PackageError("The CRX header is cut short.");
      result += (c & 0x7f) * 2 ** shift;
      if (c < 0x80) return result;
    }
    throw new PackageError("The CRX header holds a malformed number.");
  };
  while (i < b.length) {
    const key = varint();
    if ((key & 7) !== 2) throw new PackageError("The CRX header has an unexpected field type.");
    const length = varint();
    if (i + length > b.length) throw new PackageError("The CRX header is cut short.");
    out.push({ field: key >>> 3, value: b.subarray(i, i + length) });
    i += length;
  }
  return out;
}

export function parseCrx(b: Bytes): CrxContainer {
  const view = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const version = view.getUint32(4, true);
  if (version === 2) {
    const start = 16 + view.getUint32(8, true) + view.getUint32(12, true);
    if (start >= b.length) throw new PackageError("The CRX file is cut short.");
    return { version, archive: b.subarray(start), proofs: [], signedHeader: null, claimedId: null, oldKey: b.subarray(16, 16 + view.getUint32(8, true)) };
  }
  if (version !== 3) throw new PackageError(`CRX version ${version} is not supported.`);

  const headerEnd = 12 + view.getUint32(8, true);
  if (headerEnd >= b.length) throw new PackageError("The CRX file is cut short.");
  const proofs: Proof[] = [];
  let signedHeader: Bytes | null = null;
  for (const { field, value } of readFields(b.subarray(12, headerEnd))) {
    if (field === 2 || field === 3) {
      const parts = readFields(value);
      const publicKey = parts.find((p) => p.field === 1)?.value;
      const signature = parts.find((p) => p.field === 2)?.value;
      if (publicKey && signature) proofs.push({ algorithm: field === 2 ? "rsa" : "ecdsa", publicKey, signature });
    } else if (field === 10000) signedHeader = value;
  }
  const crxId = signedHeader && readFields(signedHeader).find((f) => f.field === 1)?.value;
  return {
    version,
    archive: b.subarray(headerEnd),
    proofs,
    signedHeader,
    claimedId: crxId?.length === 16 ? idFromBytes(crxId) : null,
  };
}

/** WebCrypto wants a raw 64-byte r||s signature; CRX stores ASN.1 DER. */
function derToRaw(der: Uint8Array): Bytes {
  if (der.length < 8 || der[0] !== 0x30 || der[1]! >= 0x80 || 2 + der[1]! !== der.length) throw new PackageError("Malformed ECDSA signature.");
  const raw = new Uint8Array(64);
  let i = 2;
  for (const end of [32, 64]) {
    if (i + 2 > der.length || der[i] !== 0x02) throw new PackageError("Malformed ECDSA signature.");
    const length = der[i + 1]!;
    if (length === 0 || i + 2 + length > der.length) throw new PackageError("Malformed ECDSA signature.");
    let value = der.subarray(i + 2, i + 2 + length);
    while (value.length > 32 && value[0] === 0) value = value.subarray(1);
    if (value.length > 32) throw new PackageError("Malformed ECDSA signature.");
    raw.set(value, end - value.length);
    i += 2 + length;
  }
  if (i !== der.length) throw new PackageError("Malformed ECDSA signature.");
  return raw;
}

async function verifyProof(proof: Proof, payload: Bytes): Promise<boolean> {
  try {
    if (proof.algorithm === "rsa") {
      const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
      const key = await crypto.subtle.importKey("spki", proof.publicKey, algorithm, false, ["verify"]);
      return await crypto.subtle.verify(algorithm, key, proof.signature, payload);
    }
    const key = await crypto.subtle.importKey("spki", proof.publicKey, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(proof.signature), payload);
  } catch {
    return false;
  }
}

export async function verifyCrx(crx: CrxContainer): Promise<{ signature: Signature; id: string | null }> {
  if (crx.version === 2) {
    return {
      id: crx.oldKey ? idFromBytes(await sha256(crx.oldKey)) : null,
      signature: { status: "not-checked", summary: "Old CRX2 package. Current browsers refuse this format and Fossick does not check its signature." },
    };
  }
  const invalid = (summary: string) => ({ id: crx.claimedId, signature: { status: "invalid" as const, summary } });
  if (!crx.signedHeader || !crx.claimedId || crx.proofs.length === 0) return invalid("The CRX header has no usable signature.");
  if (crx.proofs.length > 32) return invalid("The CRX header holds too many signatures to check.");

  const prefix = new TextEncoder().encode("CRX3 SignedData\0");
  const payload = new Uint8Array(prefix.length + 4 + crx.signedHeader.length + crx.archive.length);
  payload.set(prefix);
  new DataView(payload.buffer).setUint32(prefix.length, crx.signedHeader.length, true);
  payload.set(crx.signedHeader, prefix.length + 4);
  payload.set(crx.archive, prefix.length + 4 + crx.signedHeader.length);

  let developerKey = false;
  let signedBy: Signature["signedBy"];
  for (const proof of crx.proofs) {
    if (!(await verifyProof(proof, payload))) return invalid("A signature does not match the contents. The file was changed after it was signed, or is damaged.");
    const hash = await sha256(proof.publicKey);
    if (idFromBytes(hash) === crx.claimedId) developerKey = true;
    signedBy ??= STORE_KEYS[toHex(hash)];
  }
  if (!developerKey) return invalid("None of the signing keys match the extension ID in the header.");
  return {
    id: crx.claimedId,
    signature: signedBy
      ? { status: "store", signedBy, summary: `Signatures verified. Published through ${signedBy} and unchanged since.` }
      : { status: "valid", summary: "The developer signature verified, but no known store signed this package." },
  };
}
