"use client";
// Deterministic Uint8Array overwrite helper (spec: zeroize.ts).
//
// Overwrites a typed array in place with zeros and, where possible, returns
// the same view so the GC can reclaim the backing store. Call on route-leave
// and after any key material has been rendered, so a long-lived console never
// leaves a 32B derived key sitting in a React state slot.
//
// ponytail: this is a fill(0) + optional detach, not mlockall. The real
// memory-pinning is the Pi 5 enclave's L10 (mlockall in omega-*.rs); the
// browser cannot mlock, so zeroize-on-leave is the honest ceiling here.

export function zeroize(u: Uint8Array | null | undefined): void {
  if (!u) return;
  u.fill(0);
}

/** Zeroize every byte of `arr` in one pass. Returns the same array. */
export function zeroizeInPlace<T extends Uint8Array>(arr: T): T {
  arr.fill(0);
  return arr;
}
