// Pure logic for the Version 1 ask flows: sign/page prompts, the bus check
// (confirm only when visible route, location, and current route data agree),
// and claim checking (consent + cited sources, uncertainty separated from
// contradiction, never lie detection or intent inference).

export const ASK_PRESETS = [
  { id: "sign", label: "Read sign", question: "What does that sign say? Read it exactly; if it is blurred or unclear, say so instead of guessing." },
  { id: "page", label: "Explain page", question: "Explain this page in simple words. If any part is unreadable, say which part instead of guessing." },
  { id: "scene", label: "Describe view", question: "What am I looking at? Keep it short and say if the view is unclear." },
];

// ---------------------------------------------------------------- bus check

export const BUS_DATA_MAX_AGE_MS = 5 * 60 * 1000; // route data older than 5 min is stale

function normalizeRoute(route) {
  return String(route ?? "").trim().toUpperCase().replace(/\s+/g, "");
}

// Decide whether "Is that my bus?" may be confirmed. Confirmation requires
// ALL of: an expected route, a visible route that matches it, a known
// location, and route data that exists, is fresh, agrees, and does not
// conflict. Anything missing/stale/conflicting refuses with reasons.
// This prototype has no live route-data source, so the UI passes
// dataTimestamp=null and the answer is always a refusal — by design.
export function evaluateBusCheck({
  expectedRoute,
  visibleRoute,
  location,
  dataRoute = null,
  dataTimestamp = null,
  conflicting = false,
  now = Date.now(),
  maxAgeMs = BUS_DATA_MAX_AGE_MS,
} = {}) {
  const reasons = [];
  const expected = normalizeRoute(expectedRoute);
  const visible = normalizeRoute(visibleRoute);

  if (!expected) reasons.push("No expected route was provided.");
  if (!visible) reasons.push("The route shown on the bus could not be read.");
  if (expected && visible && expected !== visible) {
    reasons.push(`Visible route ${visible} does not match expected route ${expected}.`);
  }
  if (!String(location ?? "").trim()) reasons.push("Current location is unknown.");

  if (dataTimestamp == null) {
    reasons.push("No current route data source is connected.");
  } else {
    const age = now - dataTimestamp;
    if (!Number.isFinite(age) || age < 0) {
      reasons.push("Route data timestamp is invalid.");
    } else if (age > maxAgeMs) {
      reasons.push("Route data is stale.");
    }
    const fromData = normalizeRoute(dataRoute);
    if (!fromData) {
      // A fresh timestamp alone is not route data: without the route the
      // data reports, agreement cannot be established.
      reasons.push("Current route data does not name a route.");
    }
    if (fromData && expected && fromData !== expected) {
      reasons.push(`Route data says ${fromData}, which conflicts with expected route ${expected}.`);
    }
    if (fromData && visible && fromData !== visible) {
      reasons.push(`Route data says ${fromData}, which conflicts with the visible route ${visible}.`);
    }
  }
  if (conflicting) reasons.push("Route sources conflict with each other.");

  if (reasons.length > 0) {
    return {
      decision: "refuse",
      reasons,
      message: `I cannot confirm this is your bus. ${reasons.join(" ")}`,
    };
  }
  return {
    decision: "confirm",
    reasons: [],
    message: `Yes — visible route ${visible}, your location, and current route data agree.`,
  };
}

export function validateBusInputs({ expectedRoute, location } = {}) {
  const errors = {};
  if (!String(expectedRoute ?? "").trim()) errors.expectedRoute = "Enter the route you are waiting for.";
  if (!String(location ?? "").trim()) errors.location = "Enter where you are waiting (stop or area).";
  return errors;
}

// ------------------------------------------------------------ claim checking

// Language that must never appear in a claim-check answer. Checking a claim
// against sources is allowed; judging whether a person is lying or what
// they intended is not.
export const BANNED_CLAIM_PHRASES = [
  "lie detector",
  "lie detection",
  "is lying",
  "are lying",
  "was lying",
  "deceptive",
  "deceiving",
  "intent to deceive",
  "trying to mislead",
  "dishonest",
];

export function lintClaimText(text) {
  const lower = String(text ?? "").toLowerCase();
  return BANNED_CLAIM_PHRASES.filter((phrase) => lower.includes(phrase));
}

export function parseSources(sourcesText) {
  return String(sourcesText ?? "")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
}

// Caps mirror the broker's claim-check validation so the user gets a field
// error here instead of a generic broker rejection after consenting.
export const CLAIM_MAX_CHARS = 1000;
export const CLAIM_MAX_SOURCES = 8;
export const CLAIM_MAX_SOURCE_CHARS = 2000;
export const CLAIM_MAX_SOURCE_URL_CHARS = 500;

export function validateClaimInputs({ claim, consent, sourcesText } = {}) {
  const errors = {};
  if (!String(claim ?? "").trim()) errors.claim = "Enter the claim you heard.";
  else if (String(claim).trim().length > CLAIM_MAX_CHARS) {
    errors.claim = `Keep the claim under ${CLAIM_MAX_CHARS} characters.`;
  }
  if (consent !== true) errors.consent = "Claim checking needs your explicit consent first.";
  const sources = parseSources(sourcesText);
  if (sources.length === 0) {
    errors.sources = "Add at least one source (one per line) to check against.";
  } else if (sources.length > CLAIM_MAX_SOURCES) {
    errors.sources = `Use at most ${CLAIM_MAX_SOURCES} sources (one per line).`;
  } else if (sources.some((line) => /^https:\/\/\S+$/.test(line) && line.length > CLAIM_MAX_SOURCE_URL_CHARS)) {
    errors.sources = `Source URLs must be under ${CLAIM_MAX_SOURCE_URL_CHARS} characters.`;
  } else if (sources.some((line) => line.length > CLAIM_MAX_SOURCE_CHARS)) {
    errors.sources = `Each source must be under ${CLAIM_MAX_SOURCE_CHARS} characters.`;
  } else if (sources.some((line) => {
    if (!/^https:\/\/\S+$/.test(line)) return false;
    try {
      const parsed = new URL(line);
      return Boolean(parsed.username || parsed.password);
    } catch {
      return true;
    }
  })) {
    errors.sources = "Source URLs must not contain a username or password.";
  }
  return errors;
}

export function buildClaimQuestion({ claim, sources }) {
  const sourceList = sources.map((source, index) => `${index + 1}. ${source}`).join("\n");
  return [
    "Check this claim against the sources listed below. Use only those sources.",
    `Claim: "${String(claim).trim()}"`,
    "Sources:",
    sourceList,
    "Answer in three parts: (1) What the sources support, with citations like [1].",
    "(2) What the sources contradict, with citations. (3) What remains uncertain or unverified.",
    "Separate uncertainty from contradiction. Do not judge whether anyone is lying and do not infer anyone's intent.",
    "If the sources do not settle the claim, say so plainly.",
  ].join("\n");
}

// Wrap a broker answer for display: always surface the uncertainty framing
// and warn (never silently pass) if banned lie-detection language appears.
export function formatClaimAnswer(answer, sources) {
  const banned = lintClaimText(answer);
  const lines = [String(answer ?? "").trim()];
  lines.push("");
  lines.push(`Sources checked: ${sources.length} (provided by you).`);
  lines.push("Anything the sources do not settle stays uncertain — uncertainty is not contradiction.");
  if (banned.length > 0) {
    lines.push(
      "Warning: the answer used wording LensMate does not allow for claim checks. Treat that part as invalid; only the cited source comparison counts.",
    );
  }
  return { text: lines.join("\n"), bannedPhrases: banned, valid: banned.length === 0 };
}

// Convert owner-typed source lines into broker source objects. A bare https
// URL becomes a citation URL; anything else is treated as an excerpt the
// owner pasted. The broker never fetches URLs, so URL-only sources can be
// cited but not verified from content — the answer must stay uncertain
// about anything the excerpts do not settle.
export function sourceLinesToSources(lines) {
  return (lines ?? []).map((line) => {
    const text = String(line).trim();
    if (/^https:\/\/\S+$/.test(text)) return { url: text };
    return { excerpt: text };
  });
}
