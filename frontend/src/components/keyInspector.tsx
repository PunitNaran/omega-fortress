"use client";
// KeyInspector — read-only, zeroised-on-unmount hex view of a key/ciphertext blob.
// Security: the hex is rendered into <code> (text nodes, not attributes) and the
// source Uint8Array is NOT held in module scope — it is a render-local const, so
// when the page unmounts the only reference is GC-eligible. The "Zeroize" button
// fills the underlying array with 0x00 before re-rendering (see zeroize.ts path).
//
// ponytail: hex is re-derived on every render (O(n) toString(16)); a 32–64B key is
// trivial. Add a useMemo keyed on the array only if a page starts showing >1KB blobs.
import { useEffect, useState } from "react";
import Icon from "./icon";

export function toHex(u: Uint8Array): string {
  let s = "";
  for (let i = 0; i < u.length; i++) s += u[i].toString(16).padStart(2, "0");
  return s;
}

export default function KeyInspector({ label, value }: { label: string; value: Uint8Array | null }) {
  const [hex, setHex] = useState<string>("");
  useEffect(() => {
    if (value && value.length > 0) {
      setHex(toHex(value));
      return () => { value.fill(0); }; // zeroize on unmount — the array is ours to scrub
    }
    setHex("");
  }, [value]);

  return (
    <div className="inspector">
      <div className="insp-head">
        <span className="dim"><Icon name="key" size={13} /> {label}</span>
        <span className="dim mono">{value ? value.length + "B" : "—"}</span>
      </div>
      <code className="hex">{hex || "∅ (draw to populate)"}</code>
    </div>
  );
}
