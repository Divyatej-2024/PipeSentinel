import { createDemoSource } from "./demo.js";
import { createLiveSource } from "./live.js";

const configured = (import.meta.env.VITE_API_BASE_URL || "").trim().replace(/\/+$/, "");

/** Uses the API when there is one, otherwise the in-browser demo. */
export const chooseSource = async () => {
  // A configured API is always used, even when it is down, so an outage never looks like demo data.
  if (configured) return createLiveSource(configured);
  try {
    const res = await fetch("/health", { signal: AbortSignal.timeout(4_000) });
    if ("status" in (await res.json())) return createLiveSource("");
  } catch {
    // No API on this address.
  }
  return createDemoSource();
};
