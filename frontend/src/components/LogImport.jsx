import { useState } from "react";
import linuxSample from "../engine/sample-auth.txt?raw";
import windowsSample from "../engine/sample-windows.xml?raw";
import { plural } from "../format.js";

const MAX_BYTES = 8 * 1024 * 1024;

// Windows PowerShell saves redirected output as UTF-16.
const decodeFile = async (file) => {
  const bytes = new Uint8Array(await file.arrayBuffer());
  return new TextDecoder(bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le" : "utf-8").decode(bytes);
};

export function LogImport({ onImport, onDone, local }) {
  const [content, setContent] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const readFile = async (file) => {
    if (!file) return;
    if (file.size > MAX_BYTES) return setMessage("That file is over 8 MB. Split it and import the parts.");
    setContent(await decodeFile(file));
    setMessage(`${file.name} is ready to check`);
  };
  const useSample = (name, sample) => {
    setContent(sample);
    setMessage(`${name} sample is ready to check`);
  };
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setMessage("Checking");
    await new Promise((r) => setTimeout(r)); // let the message show before a large log is read
    try {
      const r = await onImport(content);
      setMessage(
        `${plural(r.lines, "entry", "entries")} read, ${plural(r.accepted, "event")} found, ${plural(r.alertIds.length, "alert")} raised or updated.` +
          (r.ignored ? ` ${plural(r.ignored, "entry", "entries")} had nothing to check.` : "") +
          (r.rejected ? ` ${plural(r.rejected, "event")} could not be used.` : ""),
      );
      if (r.accepted) setContent("");
      await onDone(r);
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="import" aria-labelledby="import-title">
      <div>
        <h2 id="import-title">Check your own log</h2>
        <p>Paste a Linux auth.log or UFW firewall log, Windows Security events saved as XML, or JSON events, one per line. Times without a zone are read as UTC.</p>
        {local && <p>The log is checked in this browser tab and is not uploaded.</p>}
      </div>
      <form onSubmit={submit}>
        <label htmlFor="log-text">Log</label>
        <textarea id="log-text" rows={7} spellCheck={false} value={content} onChange={(e) => setContent(e.target.value)} />
        <div className="actions">
          <button type="submit" className="primary" disabled={busy || !content.trim()}>Check log</button>
          <button type="button" onClick={() => useSample("Linux", linuxSample)}>Linux sample</button>
          <button type="button" onClick={() => useSample("Windows", windowsSample)}>Windows sample</button>
          <label className="file">Choose a file<input type="file" accept=".log,.txt,.xml,.json,.jsonl,.ndjson,text/plain" onChange={(e) => { readFile(e.target.files[0]); e.target.value = ""; }} /></label>
        </div>
        <p className="status" role="status">{message}</p>
      </form>
    </section>
  );
}
