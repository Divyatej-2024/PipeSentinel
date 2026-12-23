// Browser storage can be blocked or full, so reading and writing never throw.
const wrap = (pick) => ({
  get(key) {
    try {
      return pick().getItem(key);
    } catch {
      return null;
    }
  },
  set(key, value) {
    try {
      if (value === null) pick().removeItem(key);
      else pick().setItem(key, value);
    } catch {
      // The value just won't be remembered.
    }
  },
});
export const tabStorage = wrap(() => window.sessionStorage);
export const deviceStorage = wrap(() => window.localStorage);
