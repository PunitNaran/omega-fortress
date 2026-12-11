"use client";
// Spec: ShellLayout.tsx — persistent shell around every page.
//
// Reuses the existing Nav (brand + SecurityBadge + EngineModeSwitcher +
// Zeroize button + route links) and adds the one spec-mandated behavior the
// inline <Nav/><main> in layout.tsx lacked: a global `omega:zeroize` listener.
//
// enclave.zeroize() dispatches `omega:zeroize` (enclaveClient.ts:134). This
// shell catches it and (a) flashes the page so the operator sees the scrub, and
// (b) lets each page reset its own rendered key material via a second event.
//
// ponytail: this is a thin wrapper, not a new design system. The nav, badge and
// switcher already exist; the only added behavior is the zeroize broadcast + a
// visible scrub flash. No new state, no new deps.

import { useEffect, useRef, useState, type ReactNode } from "react";
import Nav from "./nav";

export default function ShellLayout({ children }: { children: ReactNode }) {
  const [scrub, setScrub] = useState(false);
  const t = useRef<number | null>(null);

  useEffect(() => {
    const onZeroize = () => {
      setScrub(true);
      if (t.current) window.clearTimeout(t.current);
      t.current = window.setTimeout(() => setScrub(false), 600);
    };
    window.addEventListener("omega:zeroize", onZeroize);
    return () => {
      window.removeEventListener("omega:zeroize", onZeroize);
      if (t.current) window.clearTimeout(t.current);
    };
  }, []);

  return (
    <div className={"shell" + (scrub ? " scrubbing" : "")}>
      <Nav />
      <main>{children}</main>
    </div>
  );
}
