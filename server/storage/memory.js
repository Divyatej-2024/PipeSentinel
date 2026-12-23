// Nothing is kept after a restart. Used for local trials and tests.
const memoryStorage = () => ({
  kind: "memory",
  load: async () => ({ events: [], alerts: [], approvals: [] }),
  save: async () => {},
  loadUsers: async () => [],
  saveUser: async () => {},
  check: async () => {},
  close: async () => {},
});

module.exports = { memoryStorage };
