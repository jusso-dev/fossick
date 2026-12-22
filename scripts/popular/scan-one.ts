/** Analyses one downloaded package and prints the report. Runs in its own process so the caller can stop it. */
import { openAsBlob } from "node:fs";
import { analyse } from "../../src/engine/analyse";
import { slim } from "../../src/engine/popular";
import type { StoreListing } from "../../src/engine/types";

const [path, id, listing] = process.argv.slice(2) as [string, string, string];
const report = await analyse({ kind: "file", name: `${id}.crx`, blob: await openAsBlob(path), listing: JSON.parse(listing) as StoreListing });
if (report.signature.status !== "store" || report.signature.signedBy !== "Chrome Web Store") throw new Error("Not signed by the Chrome Web Store");
if (report.identity.id !== id) throw new Error("The package is for a different extension");
process.stdout.write(JSON.stringify(slim(report)));
