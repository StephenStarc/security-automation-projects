import { NextResponse } from "next/server";
import { jiraStore } from "@/lib/store";

export const dynamic = "force-dynamic";

// Current Jira board — used to hydrate the UI on load so a refresh keeps state.
export async function GET() {
  return NextResponse.json({ tickets: [...jiraStore.values()] });
}
