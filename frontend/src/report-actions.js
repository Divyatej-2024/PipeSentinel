export const canDownload = import.meta.env.VITE_EMBED !== "true";

export const copyText = (content) => navigator.clipboard.writeText(content);

export const downloadText = (content, name) => {
  const url = URL.createObjectURL(new Blob([content], { type: "text/markdown" }));
  Object.assign(document.createElement("a"), { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1_000);
};
