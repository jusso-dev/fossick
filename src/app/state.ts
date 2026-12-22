import type { Source } from "../engine/analyse";
import type { Decision } from "../engine/export";
import type { Target } from "../engine/lookup";
import type { AddressCheck, AiReview } from "../engine/opinion";
import type { Report } from "../engine/types";

export interface Item {
  key: string;
  label: string;
  status: "waiting" | "downloading" | "analysing" | "done" | "failed";
  progress: string;
  report?: Report;
  /** Missing for saved reports, which hold findings but not the package itself. */
  source?: Source;
  target?: Target;
  /** Set when the report came from the daily check instead of being made in this tab. */
  daily?: boolean;
  /** Reopened from this browser's own list of past scans. */
  past?: boolean;
  /** A sample or example, which is not worth remembering. */
  demo?: boolean;
  decision?: Decision;
}

export interface State {
  items: Item[];
  /** An item key, "all" for the table of everything, "attacks" or "home". */
  view: string;
}

export type Action =
  | { type: "add"; items: Item[] }
  | { type: "update"; key: string; change: Partial<Item> }
  | { type: "decide"; key: string; decision: Decision | undefined }
  | { type: "opinion"; key: string; opinion: { review: AiReview } | { addresses: AddressCheck[] } }
  | { type: "remove"; key: string }
  | { type: "view"; view: string };

export function reduce(state: State, action: Action): State {
  switch (action.type) {
    case "add": {
      const items = [...state.items, ...action.items];
      const view = action.items.length === 1 ? action.items[0]!.key : action.items.length ? "all" : state.view;
      return { items, view };
    }
    case "update":
      return { ...state, items: state.items.map((i) => (i.key === action.key ? { ...i, ...action.change } : i)) };
    case "decide": {
      // A policy holds one decision per extension, so every version of it changes together.
      const id = state.items.find((i) => i.key === action.key)?.report?.identity.id;
      return { ...state, items: state.items.map((i) => (i.key === action.key || (id && i.report?.identity.id === id) ? { ...i, decision: action.decision } : i)) };
    }
    case "opinion":
      return { ...state, items: state.items.map((i) => (i.key === action.key && i.report ? { ...i, report: { ...i.report, ...action.opinion } } : i)) };
    case "remove": {
      const items = state.items.filter((i) => i.key !== action.key);
      return { items, view: state.view !== action.key ? (items.length ? state.view : "home") : items.length ? "all" : "home" };
    }
    case "view":
      return { ...state, view: action.view };
  }
}
