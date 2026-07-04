import { NextResponse } from "next/server";
import { runPipeline } from "@/lib/run";
import { seedStore } from "@/lib/store";
import type { OnlyFilter, Severity, Ticket } from "@/lib/types";

// Mutates the in-memory Jira store — never cache.
export const dynamic = "force-dynamic";

const ONLY: OnlyFilter[] = ["both", "detections", "vulnerabilities"];
const SEV: Severity[] = ["Critical", "High", "Medium", "Low", "Info"];

export async function POST(req: Request) {
  let body: { only?: string; minSeverity?: string; tickets?: Ticket[] } = {};
  try {
    body = await req.json();
  } catch {
    // empty body is fine — fall back to defaults
  }

  // Hydrate a cold serverless instance from the client's board so the
  // idempotency demo is reliable on a deployed link (no-op when warm).
  if (Array.isArray(body.tickets) && body.tickets.length > 0) {
    seedStore(body.tickets);
  }
  const only: OnlyFilter = ONLY.includes(body.only as OnlyFilter)
    ? (body.only as OnlyFilter)
    : "both";
  const minSeverity: Severity = SEV.includes(body.minSeverity as Severity)
    ? (body.minSeverity as Severity)
    : "Low";

  const result = await runPipeline(only, minSeverity);
  return NextResponse.json(result);
}
