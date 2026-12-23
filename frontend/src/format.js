const clock = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const clockSeconds = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const full = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

export const time = (ms) => clock.format(ms);
export const timeSeconds = (ms) => clockSeconds.format(ms);
export const dateTime = (ms) => full.format(ms);
export const words = (value) => value.replaceAll("_", " ");
export const sentence = (value) => words(value).replace(/^./, (c) => c.toUpperCase());
export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export const origin = (alert) => alert.sourceIp ?? alert.assets[0];
