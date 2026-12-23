import { botCheckPlace } from "./gate";

/**
 * Where the bot check can appear. Each screen that starts a lookup has one beside it, so the check opens where the
 * visitor is already looking. Filled in by gate.ts, and only visible when Turnstile wants them to do something.
 */
export const BotCheck = () => (
  <section ref={botCheckPlace} className="bot-check" aria-label="Bot check" inert>
    <p>Tick the box to start the lookup</p>
    <div />
  </section>
);
