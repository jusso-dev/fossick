/** Writes the published JSON Schema from the shape in src/engine/format.ts. */
import { mkdirSync, writeFileSync } from "node:fs";
import { jsonSchema } from "../src/engine/format";

const file = new URL("../public/schema/results-1.json", import.meta.url);
mkdirSync(new URL(".", file), { recursive: true });
writeFileSync(file, `${JSON.stringify(jsonSchema(), null, 2)}\n`);
