/** A small way to describe JSON, used to check, fill in and document the files Fossick reads and writes. */
import { isObject } from "./manifest";

type Primitive = "string" | "number" | "boolean";
export type Shape = Primitive | { one: readonly string[] } | { maybe: Shape } | { list: Shape; mayBeMissing?: true } | { fields: { [key: string]: Shape } };
export const object = (fields: { [key: string]: Shape }): Shape => ({ fields });
export const list = (of: Shape): Shape => ({ list: of });
export const maybe = (of: Shape): Shape => ({ maybe: of });
export const one = (...values: string[]): Shape => ({ one: values });

/** True when a value has this shape. Fields that may be null may also be missing, as in reports held in memory. */
export function fits(value: unknown, shape: Shape): boolean {
  if (typeof shape === "string") return shape === "number" ? typeof value === "number" && Number.isFinite(value) : typeof value === shape;
  if ("one" in shape) return typeof value === "string" && shape.one.includes(value);
  if ("maybe" in shape) return value === null || value === undefined || fits(value, shape.maybe);
  if ("list" in shape) return (shape.mayBeMissing && value === undefined) || (Array.isArray(value) && value.every((v) => fits(v, shape.list)));
  return isObject(value) && Object.entries(shape.fields).every(([key, inner]) => fits((value as Record<string, unknown>)[key], inner));
}

/** The same value with every field present and in a fixed order, so two exports can be compared line by line. */
export function complete(value: unknown, shape: Shape): unknown {
  if (typeof shape === "string" || "one" in shape) return value;
  if ("maybe" in shape) return value === null || value === undefined ? null : complete(value, shape.maybe);
  if ("list" in shape) return ((value as unknown[] | undefined) ?? []).map((v) => complete(v, shape.list));
  return Object.fromEntries(Object.entries(shape.fields).map(([key, inner]) => [key, complete((value as Record<string, unknown>)[key], inner)]));
}
