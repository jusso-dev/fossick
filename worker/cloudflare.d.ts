/** The few runtime types this Worker uses. */
declare module "cloudflare:workers" {
  export interface DurableObjectState {
    storage: {
      get<T>(key: string): Promise<T | undefined>;
      put(key: string, value: unknown): Promise<void>;
      getAlarm(): Promise<number | null>;
      setAlarm(at: number): Promise<void>;
      sql: { exec(query: string, ...values: (string | number | null)[]): { toArray(): Record<string, string | number | null>[] } };
    };
    exports: Record<string, { getByName(name: string): unknown }>;
  }
  export class DurableObject<Env = unknown> {
    protected ctx: DurableObjectState;
    protected env: Env;
    constructor(ctx: DurableObjectState, env: Env);
  }
}
