"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import SecurityBadge from "./securityBadge";
import EngineModeSwitcher from "./engineModeSwitcher";
import Icon from "./icon";
import { enclave } from "@/lib/enclaveClient";

const LINKS = [
  ["/landing", "Home"],
  ["/entropy", "Entropy"],
  ["/passwords", "Passwords"],
  ["/cold-vault", "Cold Vault"],
  ["/pqc-tunnel", "PQC Tunnel"],
  ["/signatures", "Signatures"],
  ["/ratchet-comms", "Ratchet Comms"],
  ["/time-capsule", "Time Capsule"],
  ["/zk-proofs", "ZK Proofs"],
  ["/pi5-hardware", "Pi 5 HW"],
  ["/settings", "Settings"],
] as const;

export default function Nav() {
  const p = usePathname();
  const [secs, setSecs] = useState(0);
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const t = setInterval(() => setSecs((s) => s + 1), 1000);
    return () => clearInterval(t);
  }, []);
  useEffect(() => setOpen(false), [p]); // close the mobile menu on navigation
  const mm = String(Math.floor(secs / 60)).padStart(2, "0");
  const ss = String(secs % 60).padStart(2, "0");

  return (
    <nav className="top">
      <div className="brand">
        <Icon name="shield" size={18} />
        <span>OMEGA</span>·FORTRESS
      </div>
      <SecurityBadge />
      <EngineModeSwitcher />
      <span className="dim mono" title="Session uptime" aria-label={`Session uptime ${mm}:${ss}`}>
        {mm}:{ss}
      </span>
      <button
        className="btn warn"
        onClick={() => enclave.zeroize()}
        title="Terminate worker (frees wasm typed arrays) + clear session storage + broadcast zeroize"
      >
        <Icon name="power" size={15} />
        Zeroize RAM
      </button>
      <button
        className="btn menu-btn"
        onClick={() => setOpen(!open)}
        aria-label={open ? "Close menu" : "Open menu"}
        aria-expanded={open}
      >
        <Icon name={open ? "close" : "menu"} size={18} />
      </button>
      <div className={"links" + (open ? " open" : "")}>
        {LINKS.map(([href, label]) => (
          <Link key={href} href={href} className={p === href ? "active" : ""}>
            {label}
          </Link>
        ))}
      </div>
    </nav>
  );
}
