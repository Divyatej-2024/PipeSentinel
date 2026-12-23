// Detection rules. Each rule looks only at events inside its own time window.
// `uses` lists the event types it needs and `trigger` the ones that make it run.
// `canApprove` marks noisy rules an analyst may switch off for one trusted source.
// Signs that someone is already inside can never be switched off.
// `scope` decides which events are counted together; `match` returns the evidence
// when the rule fires, or null when it does not.

const MIN = 60_000;
const distinct = (events, pick) => new Set(events.map(pick).filter((v) => v !== null && v !== undefined && v !== "")).size;
const ofType = (events, type) => events.filter((e) => e.eventType === type);

export const RULES = [
  {
    id: "PS-001",
    name: "Brute force login",
    severity: "high",
    windowMs: 10 * MIN,
    threshold: 6,
    canApprove: true,
    scope: "source+asset",
    uses: ["failed_login"],
    trigger: ["failed_login"],
    technique: { id: "T1110.001", name: "Password Guessing", tactic: "Credential Access" },
    logic: "6 or more failed logins for one account, from one source to one asset, within 10 minutes",
    falsePositives: "A saved password that has expired, or a misconfigured service account retrying on a timer.",
    response: [
      "Check whether any login from this source succeeded.",
      "Confirm whether the source address belongs to a known user, office or service.",
      "If it is not recognised, block the source and reset any account that was accessed.",
    ],
    match: (events) => {
      // Counted per account, so one source trying many accounts is left to PS-002.
      const latest = events.at(-1).user;
      const hits = ofType(events, "failed_login").filter((e) => e.user === latest);
      return hits.length >= 6 ? { hits, measure: hits.length, unit: "failed logins" } : null;
    },
  },
  {
    id: "PS-002",
    name: "Password spraying",
    severity: "high",
    windowMs: 10 * MIN,
    threshold: 5,
    canApprove: true,
    scope: "source",
    uses: ["failed_login"],
    trigger: ["failed_login"],
    technique: { id: "T1110.003", name: "Password Spraying", tactic: "Credential Access" },
    logic: "Failed logins for 5 or more different usernames from one source within 10 minutes",
    falsePositives: "A shared gateway or VPN address with several people mistyping passwords at once.",
    response: [
      "List the usernames tried and check each one for a later successful login.",
      "Check whether the source is a shared gateway before blocking it.",
      "Confirm multi-factor authentication is on for the accounts targeted.",
    ],
    match: (events) => {
      const hits = ofType(events, "failed_login").filter((e) => e.user);
      const users = distinct(hits, (e) => e.user);
      return users >= 5 ? { hits, measure: users, unit: "usernames tried" } : null;
    },
  },
  {
    id: "PS-003",
    name: "Successful login after repeated failures",
    severity: "critical",
    windowMs: 15 * MIN,
    threshold: 5,
    scope: "source+asset",
    uses: ["failed_login", "successful_login"],
    trigger: ["successful_login"],
    technique: { id: "T1078", name: "Valid Accounts", tactic: "Initial Access" },
    logic: "A successful login that follows 5 or more failures from the same source to the same asset within 15 minutes",
    falsePositives: "A real user who forgot their password and eventually got it right.",
    response: [
      "Contact the account owner through a known channel and ask whether it was them.",
      "If not, disable the account, end its sessions and isolate the asset.",
      "Review what the account did after the login: new accounts, downloads, privilege changes.",
    ],
    match: (events) => {
      const success = ofType(events, "successful_login").at(-1);
      if (!success) return null;
      const failures = ofType(events, "failed_login").filter((e) => e.time <= success.time);
      return failures.length >= 5
        ? { hits: [...failures, success], measure: failures.length, unit: "failures before the login" }
        : null;
    },
  },
  {
    id: "PS-004",
    name: "Port scan",
    severity: "medium",
    windowMs: 5 * MIN,
    threshold: 12,
    canApprove: true,
    scope: "source",
    uses: ["port_scan"],
    trigger: ["port_scan"],
    technique: { id: "T1046", name: "Network Service Discovery", tactic: "Discovery" },
    logic: "Connections to 12 or more different ports from one source within 5 minutes",
    falsePositives: "An authorised vulnerability scanner or a monitoring tool.",
    response: [
      "Check the source against the list of approved scanners.",
      "See which ports answered and whether they should be reachable.",
      "Look for login attempts from the same source afterwards.",
    ],
    match: (events) => {
      const hits = ofType(events, "port_scan");
      const ports = distinct(hits, (e) => e.port);
      return ports >= 12 ? { hits, measure: ports, unit: "ports probed" } : null;
    },
  },
  {
    id: "PS-005",
    name: "Malware download",
    severity: "high",
    windowMs: 1 * MIN,
    threshold: 1,
    scope: "source+asset",
    uses: ["malware_download"],
    trigger: ["malware_download"],
    technique: { id: "T1105", name: "Ingress Tool Transfer", tactic: "Command and Control" },
    logic: "Any event the sensor reports as a malware download",
    falsePositives: "Security testing files, or an overly broad sensor signature.",
    response: [
      "Isolate the asset from the network.",
      "Record the file hash and check it against threat intelligence.",
      "Find out which account and process fetched the file.",
    ],
    match: (events) => {
      const hits = ofType(events, "malware_download");
      return hits.length ? { hits, measure: hits.length, unit: "downloads" } : null;
    },
  },
  {
    id: "PS-006",
    name: "Local account created",
    severity: "medium",
    windowMs: 1 * MIN,
    threshold: 1,
    scope: "asset",
    uses: ["account_created"],
    trigger: ["account_created"],
    technique: { id: "T1136.001", name: "Create Account: Local Account", tactic: "Persistence" },
    logic: "Any new local account on a monitored asset",
    falsePositives: "Planned work by an administrator, or a package install that adds a service user.",
    response: [
      "Match the account to a change request.",
      "If there is none, disable it and find out who created it.",
    ],
    match: (events) => {
      const hits = ofType(events, "account_created");
      return hits.length ? { hits, measure: hits.length, unit: "accounts created" } : null;
    },
  },
  {
    id: "PS-007",
    name: "Suspicious traffic cluster",
    severity: "medium",
    windowMs: 5 * MIN,
    threshold: 4,
    canApprove: true,
    scope: "source+asset",
    uses: ["suspicious_traffic"],
    trigger: ["suspicious_traffic"],
    technique: { id: "T1071", name: "Application Layer Protocol", tactic: "Command and Control" },
    logic: "4 or more suspicious traffic events between one source and one asset within 5 minutes",
    falsePositives: "Backups, software updates or a new integration.",
    response: [
      "Identify the process on the asset that owns the connection.",
      "Check the destination's reputation and how much data was sent.",
    ],
    match: (events) => {
      const hits = ofType(events, "suspicious_traffic");
      return hits.length >= 4 ? { hits, measure: hits.length, unit: "traffic events" } : null;
    },
  },
  {
    id: "PS-008",
    name: "Anomalous login",
    severity: "medium",
    windowMs: 1 * MIN,
    threshold: 1,
    scope: "source+asset",
    uses: ["anomalous_login"],
    trigger: ["anomalous_login"],
    technique: { id: "T1078", name: "Valid Accounts", tactic: "Initial Access" },
    logic: "Any login the sensor reports as unusual for that account",
    falsePositives: "Travel, a new device, or a VPN exit in another country.",
    response: ["Ask the account owner to confirm the login.", "Review the account's recent activity."],
    match: (events) => {
      const hits = ofType(events, "anomalous_login");
      return hits.length ? { hits, measure: hits.length, unit: "unusual logins" } : null;
    },
  },
  {
    id: "PS-009",
    name: "Security log cleared",
    severity: "high",
    windowMs: 1 * MIN,
    threshold: 1,
    scope: "asset",
    uses: ["log_cleared"],
    trigger: ["log_cleared"],
    technique: { id: "T1070.001", name: "Clear Windows Event Logs", tactic: "Defense Evasion" },
    logic: "Any clearing of the security log on a monitored asset",
    falsePositives: "A planned rebuild or a documented maintenance task.",
    response: [
      "Find out who cleared it and whether a change request covers it.",
      "Recover what was lost from a central log server or backup.",
      "Treat the asset as compromised until someone explains it.",
    ],
    match: (events) => {
      const hits = ofType(events, "log_cleared");
      return hits.length ? { hits, measure: hits.length, unit: "log clearings" } : null;
    },
  },
  {
    id: "PS-010",
    name: "Account given administrator rights",
    severity: "high",
    windowMs: 1 * MIN,
    threshold: 1,
    scope: "asset",
    uses: ["admin_added"],
    trigger: ["admin_added"],
    technique: { id: "T1098", name: "Account Manipulation", tactic: "Privilege Escalation" },
    logic: "Any account added to the local administrators or sudo group",
    falsePositives: "An approved access request, or a new administrator being set up.",
    response: [
      "Match the change to an approved access request.",
      "If there is none, remove the account from the group and disable it.",
      "Check what the account did while it had the rights.",
    ],
    match: (events) => {
      const hits = ofType(events, "admin_added");
      return hits.length ? { hits, measure: hits.length, unit: "accounts added" } : null;
    },
  },
];

/** Rule metadata that is safe to send as JSON (no functions). */
export const describeRules = () => RULES.map(({ match, ...rule }) => rule);
