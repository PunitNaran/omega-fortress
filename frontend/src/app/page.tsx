import { redirect } from "next/navigation";

// The landing page is the entry point — redirect root there.
// The entropy console lives at /entropy (linked from nav as "Entropy").
export default function RootPage() {
  redirect("/landing");
}
