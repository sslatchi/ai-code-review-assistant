import type { ReviewReport, ReviewRequest } from "./types";

export class ApiError extends Error {}

export async function requestReview(body: ReviewRequest, signal?: AbortSignal): Promise<ReviewReport> {
  let res: Response;
  try {
    res = await fetch("/api/review", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    });
  } catch (err) {
    if ((err as Error).name === "AbortError") throw err;
    throw new ApiError("Couldn't reach the review server. Check that the backend is running on port 8000.");
  }
  if (res.status === 422) {
    const data = await res.json().catch(() => null);
    const msg = data?.detail?.[0]?.msg ?? "The request was not valid.";
    throw new ApiError(String(msg).replace(/^Value error, /, ""));
  }
  if (!res.ok) throw new ApiError(`The server returned ${res.status}. Try again in a moment.`);
  return res.json();
}
